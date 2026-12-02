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
    #[error(
        "root keyshare has {public_shares_len} public shares but total_parties={total_parties}"
    )]
    MismatchedPublicShares {
        total_parties: u8,
        public_shares_len: usize,
    },
    #[error("local party is not in the participating set")]
    LocalPartyNotParticipating,
    #[error("derived keyshare is inconsistent with the root keyshare")]
    InconsistentKeyshare,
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
    ///
    /// `participating_party_ids` must contain `root.party_id()`, hold at least
    /// `max(threshold, root.threshold())` distinct ids below `root.total_parties()`, and
    /// `root.party_public_shares()` must have one entry per party.
    ///
    /// In `party_public_shares_prime`, entries for ids in `participating_party_ids` are
    /// re-weighted for that set and tweaked; entries for other ids keep their full-quorum
    /// meaning and must not be used with the subset. The result is self-checked
    /// (`Σ_{j∈S} K_j' = pk'` and `xi_prime·G = K_i'`).
    pub fn apply_hard_derive<R: HardDeriveRoot<Point = G>>(
        root: &R,
        vrf_output_y: &[u8],
        threshold: u8,
        participating_party_ids: &[u8],
    ) -> Result<Self, HardDeriveError> {
        if threshold == 0 {
            return Err(HardDeriveError::InvalidThreshold);
        }
        // The set must reach both the caller's threshold (the VRF key's) and the root key's own
        // threshold, otherwise Lagrange interpolation over it does not reconstruct the root key.
        let required = threshold.max(root.threshold()) as usize;
        if participating_party_ids.len() < required {
            return Err(HardDeriveError::InvalidThreshold);
        }
        if root.party_public_shares().len() != root.total_parties() as usize {
            return Err(HardDeriveError::MismatchedPublicShares {
                total_parties: root.total_parties(),
                public_shares_len: root.party_public_shares().len(),
            });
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

        if !participating_party_ids.contains(&root.party_id()) {
            return Err(HardDeriveError::LocalPartyNotParticipating);
        }
        let mut xi_prime = root.scalar_share_for_participants(participating_party_ids);
        xi_prime += delta_over_t;

        // Self-check: the subset shares must add up to the derived key and the local share must
        // match its public share. Catches root keyshares that do not belong together.
        let subset_sum = participating_party_ids
            .iter()
            .fold(G::identity(), |acc, &pid| {
                acc + party_public_shares_prime[pid as usize]
            });
        let local_public = party_public_shares_prime[root.party_id() as usize];
        if subset_sum != public_key_prime || g * xi_prime != local_public {
            return Err(HardDeriveError::InconsistentKeyshare);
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
    fn honest_output_satisfies_invariants() {
        let roots = mock_roots(2, 3);
        let ids = [0u8, 2];
        let outs: Vec<_> = ids
            .iter()
            .map(|&i| {
                HardDeriveOutput::<EdwardsPoint>::apply_hard_derive(&roots[i as usize], &Y, 2, &ids)
                    .unwrap()
            })
            .collect();
        let g = <EdwardsPoint as elliptic_curve::Group>::generator();
        for (out, &i) in outs.iter().zip(&ids) {
            assert_eq!(out.public_key_prime, outs[0].public_key_prime);
            assert_eq!(g * out.xi_prime, out.party_public_shares_prime[i as usize]);
        }
        let sum: EdwardsPoint = ids
            .iter()
            .map(|&i| outs[0].party_public_shares_prime[i as usize])
            .sum();
        assert_eq!(sum, outs[0].public_key_prime);
    }

    #[test]
    fn rejects_set_below_root_threshold() {
        // Root key is 3-of-3 but the (VRF) threshold passed in is 2.
        let roots = mock_roots(3, 3);
        let err =
            HardDeriveOutput::<EdwardsPoint>::apply_hard_derive(&roots[0], &Y, 2, &[0, 1]).err();
        assert_eq!(err, Some(HardDeriveError::InvalidThreshold));
    }

    #[test]
    fn rejects_local_party_outside_set() {
        let roots = mock_roots(2, 3);
        let err =
            HardDeriveOutput::<EdwardsPoint>::apply_hard_derive(&roots[2], &Y, 2, &[0, 1]).err();
        assert_eq!(err, Some(HardDeriveError::LocalPartyNotParticipating));
    }

    #[test]
    fn rejects_wrong_public_share_count() {
        let mut roots = mock_roots(2, 3);
        roots[0].public_shares.pop();
        let err =
            HardDeriveOutput::<EdwardsPoint>::apply_hard_derive(&roots[0], &Y, 2, &[0, 1]).err();
        assert_eq!(
            err,
            Some(HardDeriveError::MismatchedPublicShares {
                total_parties: 3,
                public_shares_len: 2
            })
        );
    }

    #[test]
    fn rejects_inconsistent_root_shares() {
        let mut roots = mock_roots(2, 3);
        // Public share of party 1 does not belong to this key.
        roots[0].public_shares[1] += <EdwardsPoint as elliptic_curve::Group>::generator();
        let err =
            HardDeriveOutput::<EdwardsPoint>::apply_hard_derive(&roots[0], &Y, 2, &[0, 1]).err();
        assert_eq!(err, Some(HardDeriveError::InconsistentKeyshare));

        // Local secret share does not match its public share.
        let mut roots = mock_roots(2, 3);
        roots[0].d_i += curve25519_dalek::Scalar::ONE;
        let err =
            HardDeriveOutput::<EdwardsPoint>::apply_hard_derive(&roots[0], &Y, 2, &[0, 1]).err();
        assert_eq!(err, Some(HardDeriveError::InconsistentKeyshare));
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
