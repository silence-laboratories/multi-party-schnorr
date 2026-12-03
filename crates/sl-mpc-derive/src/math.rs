// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

//! Lagrange helpers for hard derivation (same formulas as the main crate's `common::math`).

use crypto_bigint::subtle::ConstantTimeEq;
use elliptic_curve::Group;
use ff::Field;

/// Recover Shamir share d_i from additive share w_i.
pub fn shamir_share_from_additive_share<G: Group>(
    additive_share: G::Scalar,
    party_id: u8,
    participating_party_ids: impl IntoIterator<Item = u8>,
) -> G::Scalar
where
    G::Scalar: Field,
{
    let coeff = get_lagrange_coeff::<G>(&party_id, participating_party_ids);
    additive_share * coeff.invert().unwrap()
}

/// Additive public share for `party_id` over the active set, from a full-quorum share.
pub fn participant_public_share<G: Group>(
    full_quorum_share: &G,
    party_id: u8,
    total_parties: u8,
    pid_list: impl IntoIterator<Item = u8>,
) -> G
where
    G::Scalar: Field,
{
    let full_coeff = get_lagrange_coeff::<G>(&party_id, 0..total_parties);
    let part_coeff = get_lagrange_coeff::<G>(&party_id, pid_list);
    *full_quorum_share * (part_coeff * full_coeff.invert().unwrap())
}

/// Lagrange coefficient at zero for `my_party_id` over `party_ids`.
///
/// Party `i` sits at evaluation point `i + 1`, computed in `u64`, so every `u8` id (including 255)
/// is valid. `party_ids` must hold distinct ids: a repeated id (other than `my_party_id`, which
/// is skipped) is multiplied in twice. Distinct small evaluation points never differ by zero, so
/// the inversions in these helpers cannot fail for `u8` ids; callers are responsible for
/// rejecting duplicates and out-of-range ids (`apply_hard_derive` does).
pub fn get_lagrange_coeff<G: Group>(
    my_party_id: &u8,
    party_ids: impl IntoIterator<Item = u8>,
) -> G::Scalar {
    let mut coeff = G::Scalar::ONE;
    let x_i = G::Scalar::from(u64::from(*my_party_id) + 1);
    for party_id in party_ids {
        let x_j = G::Scalar::from(u64::from(party_id) + 1);
        if x_i.ct_ne(&x_j).into() {
            let sub = x_j - x_i;
            coeff *= x_j * sub.invert().unwrap();
        }
    }
    coeff
}

#[cfg(all(test, feature = "eddsa"))]
mod tests {
    use curve25519_dalek::{EdwardsPoint, Scalar};

    use super::*;

    #[test]
    fn lagrange_coeff_handles_party_id_255() {
        // Points are id + 1: ids 0 and 255 map to 1 and 256.
        let ids = [0u8, 255];
        let at_0 = get_lagrange_coeff::<EdwardsPoint>(&0, ids);
        let at_255 = get_lagrange_coeff::<EdwardsPoint>(&255, ids);
        assert_eq!(at_0, Scalar::from(256u64) * Scalar::from(255u64).invert());
        assert_eq!(at_255, -Scalar::from(255u64).invert());
        assert_ne!(at_0, Scalar::ZERO);
        assert_eq!(at_0 + at_255, Scalar::ONE);
    }

    #[test]
    fn public_share_and_shamir_helpers_accept_id_255() {
        let ids = [254u8, 255];
        let k = EdwardsPoint::generator();
        // Does not panic and round-trips through the coefficient.
        let _ = participant_public_share::<EdwardsPoint>(&k, 255, 255, ids);
        let w = Scalar::from(5u64);
        let d = shamir_share_from_additive_share::<EdwardsPoint>(w, 255, ids);
        assert_eq!(d * get_lagrange_coeff::<EdwardsPoint>(&255, ids), w);
    }
}
