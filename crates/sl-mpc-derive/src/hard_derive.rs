// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

//! MPC hard derivation tweak (VRF bytes → Δ, update signing root). No VRF protocol rounds.

use alloc::{vec, vec::Vec};

use ff::Field;
use thiserror::Error;

use crate::{
    math::participant_public_share,
    protocol::{HARD_DERIVE_CHAINCODE_BYTES, HARD_DERIVE_DELTA_BYTES, HARD_DERIVE_VRF_OUTPUT_BITS},
    traits::{GroupElem, HardDeriveRoot, HardDeriveSigning},
};

/// Result of hard derivation for one party (signing curve only).
///
/// **Secret.** `xi_prime` is this party's additive share of the derived key and `chain_code` is
/// the child chain code. `Debug` redacts both, there is no `PartialEq`, and both are overwritten
/// when the value is dropped. Clones are independent copies with the same behaviour.
#[derive(Clone)]
pub struct HardDeriveOutput<G: GroupElem> {
    pub xi_prime: G::Scalar,
    pub public_key_prime: G,
    pub party_public_shares_prime: Vec<G>,
    pub chain_code: [u8; 32],
}

impl<G: GroupElem> core::fmt::Debug for HardDeriveOutput<G> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HardDeriveOutput")
            .field("xi_prime", &"<redacted>")
            .field("public_key_prime", &self.public_key_prime)
            .field("party_public_shares_prime", &self.party_public_shares_prime)
            .field("chain_code", &"<redacted>")
            .finish()
    }
}

/// Manual `Drop` (not `ZeroizeOnDrop`): the generic curve scalar does not implement
/// `zeroize::Zeroize`, so `xi_prime` is overwritten with the default (zero) scalar instead.
impl<G: GroupElem> Drop for HardDeriveOutput<G> {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl<G: GroupElem> HardDeriveOutput<G> {
    fn wipe(&mut self) {
        self.xi_prime = G::Scalar::default();
        self.chain_code = [0u8; 32];
    }
}

#[derive(Error, Debug, PartialEq, Eq)]
pub enum HardDeriveError {
    #[error("VRF output length mismatch")]
    InvalidVrfOutputLength,
    #[error("threshold must be positive")]
    InvalidThreshold,
    #[error(
        "participating party id {pid} out of range (total_parties={total_parties}, public_shares_len={public_shares_len})"
    )]
    InvalidParticipatingPartyId {
        pid: u8,
        total_parties: u8,
        public_shares_len: usize,
    },
    #[error("duplicate participating party id {pid}")]
    DuplicateParticipatingPartyId { pid: u8 },
}

impl<G> HardDeriveOutput<G>
where
    G: GroupElem + HardDeriveSigning,
    G::Scalar: Field + From<u64>,
{
    /// Split VRF output y into delta_prime and chain code c_tilde.
    pub fn split_vrf_output(y: &[u8]) -> Result<(Vec<u8>, [u8; 32]), HardDeriveError> {
        if y.len() != HARD_DERIVE_VRF_OUTPUT_BITS.div_ceil(8) {
            return Err(HardDeriveError::InvalidVrfOutputLength);
        }
        let delta_prime = y[..HARD_DERIVE_DELTA_BYTES].to_vec();
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(
            &y[HARD_DERIVE_DELTA_BYTES..HARD_DERIVE_DELTA_BYTES + HARD_DERIVE_CHAINCODE_BYTES],
        );
        Ok((delta_prime, chain_code))
    }

    /// Hard derivation: symmetric tweak of the reconstructed signing key in additive form.
    pub fn apply_hard_derive<R: HardDeriveRoot<Point = G>>(
        root: &R,
        vrf_output_y: &[u8],
        threshold: u8,
        participating_party_ids: &[u8],
    ) -> Result<Self, HardDeriveError> {
        if threshold == 0 {
            return Err(HardDeriveError::InvalidThreshold);
        }
        if participating_party_ids.len() < threshold as usize {
            return Err(HardDeriveError::InvalidThreshold);
        }

        let (delta_prime, chain_code) = Self::split_vrf_output(vrf_output_y)?;
        let delta = G::delta_from_vrf(&delta_prime);

        let participant_count = G::Scalar::from(participating_party_ids.len() as u64);
        let delta_over_t = delta * participant_count.invert().unwrap();

        let g = G::generator();
        let delta_g = g * delta;
        let delta_over_t_g = g * delta_over_t;

        let public_key_prime = *root.public_key() + delta_g;

        let total_parties = root.total_parties();
        let mut party_public_shares_prime = root.party_public_shares().to_vec();
        let public_shares_len = party_public_shares_prime.len();
        let mut seen_participants = vec![false; public_shares_len];
        for &pid in participating_party_ids {
            let pid_index = pid as usize;
            if pid >= total_parties || pid_index >= public_shares_len {
                return Err(HardDeriveError::InvalidParticipatingPartyId {
                    pid,
                    total_parties,
                    public_shares_len,
                });
            }
            if seen_participants[pid_index] {
                return Err(HardDeriveError::DuplicateParticipatingPartyId { pid });
            }
            seen_participants[pid_index] = true;
        }
        for &pid in participating_party_ids {
            let pid_index = pid as usize;
            let k_j = participant_public_share(
                &party_public_shares_prime[pid_index],
                pid,
                total_parties,
                participating_party_ids.iter().copied(),
            );
            party_public_shares_prime[pid_index] = k_j + delta_over_t_g;
        }

        let mut xi_prime = root.scalar_share_for_participants(participating_party_ids);
        if participating_party_ids.contains(&root.party_id()) {
            xi_prime += delta_over_t;
        }

        Ok(Self {
            xi_prime,
            public_key_prime,
            party_public_shares_prime,
            chain_code,
        })
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use alloc::vec::Vec;

    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, EdwardsPoint, Scalar};
    use rand::Rng;

    use crate::{math::get_lagrange_coeff, traits::HardDeriveRoot};

    /// Shamir root key (`t`-of-`n` over Ed25519) with consistent public additive shares.
    pub struct MockRoot {
        pub party_id: u8,
        pub threshold: u8,
        pub total_parties: u8,
        pub d_i: Scalar,
        pub public_key: EdwardsPoint,
        pub public_shares: Vec<EdwardsPoint>,
    }

    pub fn mock_roots(t: u8, n: u8) -> Vec<MockRoot> {
        let mut rng = rand::thread_rng();
        let coeffs: Vec<Scalar> = (0..t)
            .map(|_| Scalar::from_bytes_mod_order(rng.gen()))
            .collect();
        let eval = |x: u64| {
            coeffs
                .iter()
                .rev()
                .fold(Scalar::ZERO, |acc, c| acc * Scalar::from(x) + c)
        };
        let d: Vec<Scalar> = (0..n).map(|i| eval(u64::from(i) + 1)).collect();
        let g = ED25519_BASEPOINT_POINT;
        let shares: Vec<EdwardsPoint> = (0..n)
            .map(|j| g * (get_lagrange_coeff::<EdwardsPoint>(&j, 0..n) * d[j as usize]))
            .collect();
        let public_key = g * coeffs[0];
        (0..n)
            .map(|i| MockRoot {
                party_id: i,
                threshold: t,
                total_parties: n,
                d_i: d[i as usize],
                public_key,
                public_shares: shares.clone(),
            })
            .collect()
    }

    impl HardDeriveRoot for MockRoot {
        type Point = EdwardsPoint;

        fn party_id(&self) -> u8 {
            self.party_id
        }
        fn threshold(&self) -> u8 {
            self.threshold
        }
        fn total_parties(&self) -> u8 {
            self.total_parties
        }
        fn public_key(&self) -> &EdwardsPoint {
            &self.public_key
        }
        fn party_public_shares(&self) -> &[EdwardsPoint] {
            &self.public_shares
        }
        fn scalar_share_for_participants(&self, ids: &[u8]) -> Scalar {
            get_lagrange_coeff::<EdwardsPoint>(&self.party_id, ids.iter().copied()) * self.d_i
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use curve25519_dalek::EdwardsPoint;

    use super::test_support::mock_roots;
    use super::*;

    const Y: [u8; 80] = [7u8; 80];

    #[test]
    fn debug_redacts_secret_fields() {
        let roots = mock_roots(2, 3);
        let out =
            HardDeriveOutput::<EdwardsPoint>::apply_hard_derive(&roots[0], &Y, 2, &[0, 1]).unwrap();

        let rendered = format!("{out:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(&format!("{:?}", out.xi_prime)));
        assert!(!rendered.contains(&format!("{:?}", out.chain_code)));
    }

    #[test]
    fn wipe_clears_secret_fields() {
        let roots = mock_roots(2, 3);
        let mut out =
            HardDeriveOutput::<EdwardsPoint>::apply_hard_derive(&roots[0], &Y, 2, &[0, 1]).unwrap();
        assert_ne!(out.chain_code, [0u8; 32]);
        out.wipe();
        assert_eq!(out.chain_code, [0u8; 32]);
        assert_eq!(out.xi_prime, curve25519_dalek::Scalar::ZERO);
    }
}
