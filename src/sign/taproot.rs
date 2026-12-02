// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

use alloc::vec::Vec;

use elliptic_curve::ops::Reduce;
use k256::{schnorr::Signature, ProjectivePoint, Scalar, U256};
use signature::hazmat::PrehashVerifier;

use messages::{SignComplete, SignMsg3};
use sha2::{Digest, Sha256};

use crate::{
    common::traits::{Round, ScalarReduce},
    keygen::Keyshare,
};

use super::*;

#[allow(unused)]
const CHALLENGE_TAG: &[u8] = b"BIP0340/challenge";

/// Concatenation of hash of challenge tag:  [sha256("BIP0340/challenge") || sha256("BIP0340/challenge")]
const CHALLENGE_TAG_HASH: &[u8] = &[
    123, 181, 45, 122, 159, 239, 88, 50, 62, 177, 191, 122, 64, 125, 179, 130, 210, 243, 242, 216,
    27, 177, 34, 79, 73, 254, 81, 143, 109, 72, 211, 124, 123, 181, 45, 122, 159, 239, 88, 50, 62,
    177, 191, 122, 64, 125, 179, 130, 210, 243, 242, 216, 27, 177, 34, 79, 73, 254, 81, 143, 109,
    72, 211, 124,
];

/// Concatenation of hash of tag:  [sha256("TapTweak") || sha256("TapTweak")]
const TAP_TWEAK_HASH: &[u8] = &[
    232, 15, 225, 99, 156, 156, 160, 80, 227, 175, 27, 57, 193, 67, 198, 62, 66, 156, 188, 235, 21,
    217, 64, 251, 181, 197, 161, 244, 175, 87, 197, 233, 232, 15, 225, 99, 156, 156, 160, 80, 227,
    175, 27, 57, 193, 67, 198, 62, 66, 156, 188, 235, 21, 217, 64, 251, 181, 197, 161, 244, 175,
    87, 197, 233,
];

impl Keyshare<k256::ProjectivePoint> {
    /// Return the taproot public key, tweaked according to the Taproot BIP340 specification.
    /// https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
    pub fn get_taproot_public_key(&self) -> Option<k256::schnorr::VerifyingKey> {
        taproot_public_key(&self.public_key)
    }
}

/// Return the taproot public key, tweaked according to the Taproot BIP340 specification.
/// https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
pub fn taproot_public_key(
    public_key: &k256::ProjectivePoint,
) -> Option<k256::schnorr::VerifyingKey> {
    use elliptic_curve::point::AffineCoordinates;
    use elliptic_curve::point::DecompactPoint;
    let pubkey = k256::PublicKey::from_affine(Option::from(k256::AffinePoint::decompact(
        &public_key.to_affine().x(),
    ))?)
    .ok()?;

    k256::schnorr::VerifyingKey::try_from(pubkey).ok()
}

impl Round for SignReady<ProjectivePoint> {
    type InputMessage = ();
    type Input = ();
    type Error = SignError;
    type Output = (PartialSign<ProjectivePoint>, SignMsg3<ProjectivePoint>);

    /// The signer party processes the message to sign and returns the partial signature
    /// # Arguments
    /// * `msg_hash` - 32 bytes hash of the message to sign. It must be the output of a secure hash function.
    fn process(self, _: Self::Input) -> Result<Self::Output, Self::Error> {
        use elliptic_curve::point::AffineCoordinates;
        if self.message.len() != 32 {
            return Err(SignError::InvalidDigest);
        }
        let x_only_pubkey =
            taproot_public_key(&self.public_key).ok_or(SignError::InvalidKeyDerivation)?;
        let tweak: [u8; 32] = Sha256::new()
            .chain_update(TAP_TWEAK_HASH)
            .chain_update(x_only_pubkey.to_bytes())
            .finalize()
            .into();
        let tweak_scalar = Scalar::reduce_from_bytes(&tweak);

        let mut internal_point = self.public_key;
        let mut internal_share = self.d_i;
        if internal_point.to_affine().y_is_odd().unwrap_u8() == 1 {
            internal_point = -internal_point;
            internal_share = -internal_share;
        }

        let tweaked_big_p =
            (internal_point + ProjectivePoint::GENERATOR * tweak_scalar).to_affine();

        let big_r = self.big_r.to_affine();
        let mut k_i = self.k_i;

        if big_r.y_is_odd().unwrap_u8() == 1 {
            k_i = -k_i;
        }

        let parties = self.pid_list.len();
        let parties_inv: Scalar = Option::from(Scalar::from(parties as u64).invert())
            .ok_or(SignError::InvalidThreshold)?;
        let mut tweaked_share = internal_share + (tweak_scalar * parties_inv);

        if tweaked_big_p.y_is_odd().unwrap_u8() == 1 {
            tweaked_share = -tweaked_share;
        }

        let e = <k256::Scalar as Reduce<U256>>::reduce_bytes(
            &Sha256::new()
                .chain_update(CHALLENGE_TAG_HASH)
                .chain_update(big_r.x())
                .chain_update(tweaked_big_p.x())
                .chain_update(&self.message)
                .finalize(),
        );

        let s_i = k_i + tweaked_share * e;

        let msg3 = SignMsg3 {
            from_party: self.party_id,
            session_id: self.session_id,
            s_i,
        };

        let next = PartialSign {
            public_key: self.public_key,
            party_id: self.party_id,
            session_id: self.session_id,
            big_r: self.big_r,
            s_i,
            msg_to_sign: self.message,
            pid_list: self.pid_list,
        };

        Ok((next, msg3))
    }
}

impl Round for PartialSign<ProjectivePoint> {
    type InputMessage = SignMsg3<ProjectivePoint>;
    type Input = Vec<SignMsg3<ProjectivePoint>>;
    type Error = SignError;
    type Output = (Signature, SignComplete);

    fn process(self, messages: Self::Input) -> Result<Self::Output, Self::Error> {
        use elliptic_curve::point::AffineCoordinates;
        let messages = validate_input_messages(messages, &self.pid_list)?;
        check_session_ids(
            messages.iter().map(|m| (m.from_party, &m.session_id)),
            &self.session_id,
        )?;
        let mut s = self.s_i;

        for msg in messages {
            if msg.from_party == self.party_id {
                continue;
            }

            s += msg.s_i;
        }

        let r = self.big_r.to_affine().x();
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&r);
        sig_bytes[32..].copy_from_slice(&s.to_bytes());

        let signature =
            Signature::try_from(sig_bytes.as_ref()).map_err(|_| SignError::InvalidSignature)?;

        let x_only_pubkey =
            taproot_public_key(&self.public_key).ok_or(SignError::InvalidKeyDerivation)?;
        let tweak: [u8; 32] = Sha256::new()
            .chain_update(TAP_TWEAK_HASH)
            .chain_update(x_only_pubkey.to_bytes())
            .finalize()
            .into();
        let tweak_scalar = Scalar::reduce_from_bytes(&tweak);

        let mut internal_point = self.public_key;
        if internal_point.to_affine().y_is_odd().unwrap_u8() == 1 {
            internal_point = -internal_point;
        }

        let tweaked_pubkey = internal_point + ProjectivePoint::GENERATOR * tweak_scalar;
        taproot_public_key(&tweaked_pubkey)
            .ok_or(SignError::InvalidKeyDerivation)?
            .verify_prehash(&self.msg_to_sign, &signature)
            .map_err(|_| SignError::InvalidSignature)?;

        let sign_complete = SignComplete {
            from_party: self.party_id,
            session_id: self.session_id,
            signature: sig_bytes,
        };

        Ok((signature, sign_complete))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    use derivation_path::DerivationPath;
    use k256::ProjectivePoint;
    use rand::seq::SliceRandom;

    use crate::common::{
        utils::support::{run_keygen, run_round},
        Bip32Public, Legacy, SoftDeriveChildHmac,
    };

    fn finish_sign_rounds(parties: Vec<SignerParty<R0, k256::ProjectivePoint>>) -> Signature {
        let (parties, msgs): (Vec<_>, Vec<_>) = run_round(parties, ()).into_iter().unzip();
        let (parties, msgs): (Vec<_>, Vec<_>) = run_round(parties, msgs).into_iter().unzip();
        let ready_parties = run_round(parties, msgs);
        let (parties, partial_sigs): (Vec<_>, Vec<_>) =
            run_round(ready_parties, ()).into_iter().unzip();
        let (signatures, _): (Vec<_>, Vec<_>) =
            run_round(parties, partial_sigs).into_iter().unzip();
        signatures[0]
    }

    fn run_sign<F>(shares: Vec<Keyshare<k256::ProjectivePoint>>) -> Signature
    where
        F: SoftDeriveChildHmac<k256::ProjectivePoint>,
    {
        let msg = b"The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
        let msg_hash: [u8; 32] = Sha256::digest(msg).into();
        let path: DerivationPath = "m".parse().unwrap();

        let mut rng = rand::thread_rng();
        let parties = shares
            .into_iter()
            .map(Arc::new)
            .map(|keyshare| {
                SignerParty::<_, k256::ProjectivePoint>::new_with_format::<_, F>(
                    keyshare,
                    msg_hash,
                    path.clone(),
                    &mut rng,
                )
            })
            .collect();

        finish_sign_rounds(parties)
    }

    fn run_sign_via_new(shares: Vec<Keyshare<k256::ProjectivePoint>>) {
        let msg = b"The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
        let msg_hash: [u8; 32] = Sha256::digest(msg).into();
        let path: DerivationPath = "m".parse().unwrap();

        let mut rng = rand::thread_rng();
        let parties = shares
            .into_iter()
            .map(Arc::new)
            .map(|keyshare| {
                SignerParty::<_, k256::ProjectivePoint>::new(
                    keyshare,
                    msg_hash,
                    path.clone(),
                    &mut rng,
                )
            })
            .collect();
        finish_sign_rounds(parties);
    }

    fn run_sign_both_formats<const T: usize, const N: usize, const K: usize>() {
        let shares = run_keygen::<T, N, ProjectivePoint>();
        let subset: Vec<_> = shares
            .choose_multiple(&mut rand::thread_rng(), K)
            .cloned()
            .collect();
        run_sign_via_new(subset.clone());
        run_sign::<Legacy>(subset.clone());
        run_sign::<Bip32Public>(subset);
    }

    fn bip341_output_key(internal_key: &k256::ProjectivePoint) -> k256::ProjectivePoint {
        use elliptic_curve::point::{AffineCoordinates, DecompactPoint};

        let x_only = internal_key.to_affine().x();
        let even_y_internal_key = k256::ProjectivePoint::from(
            Option::<k256::AffinePoint>::from(k256::AffinePoint::decompact(&x_only)).unwrap(),
        );
        let tweak: [u8; 32] = Sha256::new()
            .chain_update(TAP_TWEAK_HASH)
            .chain_update(x_only)
            .finalize()
            .into();

        even_y_internal_key + ProjectivePoint::GENERATOR * Scalar::reduce_from_bytes(&tweak)
    }

    fn run_sign_at_path(
        shares: &[Keyshare<k256::ProjectivePoint>],
        path: &DerivationPath,
        msg_hash: [u8; 32],
    ) -> Signature {
        let mut rng = rand::thread_rng();
        let parties = shares
            .iter()
            .cloned()
            .map(Arc::new)
            .map(|keyshare| {
                SignerParty::<_, k256::ProjectivePoint>::new_with_format::<_, Legacy>(
                    keyshare,
                    msg_hash,
                    path.clone(),
                    &mut rng,
                )
            })
            .collect();

        finish_sign_rounds(parties)
    }

    fn run_sign_derived_paths<const T: usize, const N: usize, const K: usize>() {
        use elliptic_curve::point::AffineCoordinates;

        let msg = b"The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
        let msg_hash: [u8; 32] = Sha256::digest(msg).into();
        let shares = run_keygen::<T, N, ProjectivePoint>();
        let subset: Vec<_> = shares
            .choose_multiple(&mut rand::thread_rng(), K)
            .cloned()
            .collect();

        let mut odd_y_paths = vec![];
        let mut rejected_paths = vec![];

        for path in core::iter::once("m".into()).chain((0..20).map(|index| format!("m/{index}"))) {
            let derivation_path: DerivationPath = path.parse().unwrap();
            let (_, internal_key) = subset[0]
                .derive_with_offset::<Legacy>(&derivation_path)
                .unwrap();
            let output_key = taproot_public_key(&bip341_output_key(&internal_key)).unwrap();
            let signature = run_sign_at_path(&subset, &derivation_path, msg_hash);

            if internal_key.to_affine().y_is_odd().unwrap_u8() == 1 {
                odd_y_paths.push(path.clone());
            }

            if output_key.verify_prehash(&msg_hash, &signature).is_err() {
                rejected_paths.push(path);
            }
        }

        assert!(!odd_y_paths.is_empty());
        assert!(
            rejected_paths.is_empty(),
            "rejected paths: {rejected_paths:?}, odd y paths: {odd_y_paths:?}"
        );
    }

    #[test]
    fn sign_2_2() {
        run_sign_both_formats::<2, 2, 2>();
    }

    #[test]
    fn sign_2_3() {
        run_sign_both_formats::<2, 3, 2>();
    }

    #[test]
    fn sign_2_3_3() {
        run_sign_both_formats::<2, 3, 3>();
    }

    #[test]
    fn sign_3_3() {
        run_sign_both_formats::<3, 3, 3>();
    }

    #[test]
    fn sign_3_5() {
        run_sign_both_formats::<3, 5, 3>();
    }

    #[test]
    fn sign_5_10() {
        run_sign_both_formats::<5, 10, 5>();
    }

    #[test]
    fn sign_derived_paths_2_2() {
        run_sign_derived_paths::<2, 2, 2>();
    }

    #[test]
    fn sign_derived_paths_2_3() {
        run_sign_derived_paths::<2, 3, 2>();
    }

    #[test]
    fn sign_ready_with_wrong_message_length_returns_err() {
        let shares = run_keygen::<2, 2, ProjectivePoint>();
        let mut rng = rand::thread_rng();
        let path: DerivationPath = "m/0".parse().unwrap();
        let parties: Vec<_> = shares
            .iter()
            .map(|ks| {
                SignerParty::<_, ProjectivePoint>::new(
                    Arc::new(ks.clone()),
                    [7u8; 32],
                    path.clone(),
                    &mut rng,
                )
            })
            .collect();
        let (parties, msgs): (Vec<_>, Vec<_>) = run_round(parties, ()).into_iter().unzip();
        let (parties, msgs): (Vec<_>, Vec<_>) = run_round(parties, msgs).into_iter().unzip();
        let mut ready: Vec<_> = run_round(parties, msgs);

        // a tampered persisted state must not crash the process
        ready[0].message = vec![1, 2, 3];
        assert!(matches!(
            ready.remove(0).process(()).err(),
            Some(SignError::InvalidDigest)
        ));
    }

    #[test]
    fn try_new_returns_err_for_hardened_path() {
        let shares = run_keygen::<2, 2, ProjectivePoint>();
        let mut rng = rand::thread_rng();
        let r = SignerParty::<_, ProjectivePoint>::try_new(
            Arc::new(shares[0].clone()),
            [7u8; 32],
            "m/0'".parse().unwrap(),
            &mut rng,
        );
        assert!(matches!(r, Err(SignError::InvalidKeyDerivation)));
    }
}
