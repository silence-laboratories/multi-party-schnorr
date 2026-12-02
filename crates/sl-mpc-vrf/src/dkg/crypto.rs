// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

use alloc::vec::Vec;

use curve25519_dalek::{RistrettoPoint, Scalar};
use elliptic_curve::group::GroupEncoding;
use ff::Field;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sl_mpc_mate::math::GroupPolynomial;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::error::VrfKeygenError;

pub type SessionId = [u8; 32];
pub type HashBytes = [u8; 32];

pub const P2P_SHARE_SIZE: usize = 64;

/// Per-receiver Shamir share and chain-code sid (plaintext P2P payload in round 2).
///
/// **Secret.** `data` holds the recipient's Shamir share. Never broadcast it, log it or send it
/// over an unencrypted channel; anyone who collects `t` shares can reconstruct the VRF key.
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct P2pShare {
    pub sender_pid: u8,
    pub receiver_pid: u8,
    #[cfg_attr(feature = "serde", serde(with = "serde_bytes"))]
    pub data: [u8; P2P_SHARE_SIZE],
}

impl P2pShare {
    pub fn new(sender_pid: u8, receiver_pid: u8, data: [u8; P2P_SHARE_SIZE]) -> Self {
        Self {
            sender_pid,
            receiver_pid,
            data,
        }
    }
}

/// Secret dealing polynomial. Coefficients are wiped on drop.
///
/// Serializes like `sl_mpc_mate::math::Polynomial` (a single `coeffs` field).
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct SecretPolynomial {
    coeffs: Vec<Scalar>,
}

impl SecretPolynomial {
    pub(crate) fn random<R: rand::CryptoRng + rand::RngCore>(rng: &mut R, degree: usize) -> Self {
        Self {
            coeffs: (0..=degree).map(|_| Scalar::random(&mut *rng)).collect(),
        }
    }

    pub(crate) fn commit(&self) -> GroupPolynomial<RistrettoPoint> {
        GroupPolynomial::new(self.coeffs.iter().map(RistrettoPoint::mul_base).collect())
    }

    /// Horner evaluation at `x`.
    pub(crate) fn evaluate_at(&self, x: &Scalar) -> Scalar {
        self.coeffs
            .iter()
            .rev()
            .fold(Scalar::ZERO, |acc, coeff| acc * x + coeff)
    }

    pub(crate) fn iter(&self) -> core::slice::Iter<'_, Scalar> {
        self.coeffs.iter()
    }
}

#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Clone)]
pub struct DLogProof {
    pub t: Vec<u8>,
    pub s: Scalar,
}

impl DLogProof {
    pub fn prove<R: rand::CryptoRng + rand::RngCore>(
        session_id: &SessionId,
        x: &Scalar,
        rng: &mut R,
    ) -> Self {
        let r = Scalar::random(rng);
        let t = RistrettoPoint::mul_base(&r);
        let y = RistrettoPoint::mul_base(x);
        let c = Self::fiat_shamir(session_id, &y, &t);
        Self {
            t: t.compress().to_bytes().to_vec(),
            s: r + c * x,
        }
    }

    pub fn verify(&self, session_id: &SessionId, y: &RistrettoPoint) -> bool {
        let t_bytes: [u8; 32] = match self.t.as_slice().try_into() {
            Ok(bytes) => bytes,
            Err(_) => return false,
        };
        let t = match Option::<RistrettoPoint>::from(RistrettoPoint::from_bytes(&t_bytes)) {
            Some(point) => point,
            None => return false,
        };
        let c = Self::fiat_shamir(session_id, y, &t);
        let lhs = RistrettoPoint::mul_base(&self.s);
        let rhs = t + *y * c;
        lhs == rhs
    }

    fn fiat_shamir(session_id: &SessionId, y: &RistrettoPoint, t: &RistrettoPoint) -> Scalar {
        let bytes: [u8; 32] = Sha256::new()
            .chain_update(b"DLogProof-Challenge")
            .chain_update(session_id)
            .chain_update(b"y")
            .chain_update(y.compress().as_bytes())
            .chain_update(b"t")
            .chain_update(t.compress().as_bytes())
            .chain_update(b"base-point")
            .chain_update(RistrettoPoint::mul_base(&Scalar::ONE).compress().as_bytes())
            .finalize()
            .into();
        Scalar::from_bytes_mod_order(bytes)
    }
}

/// Round-1 commitment over the public opening (polynomial + `r_i` + `chain_code_id`).
/// Shamir shares are not included: they are delivered P2P and checked with Feldman.
pub fn hash_commitment(
    session_id: &SessionId,
    party_id: u8,
    big_a_i_poly: &[RistrettoPoint],
    r_i: &[u8; 32],
    chain_code_id: &[u8; 32],
) -> HashBytes {
    let mut hasher = Sha256::new()
        .chain_update(b"SL-Keygen-Commitment")
        .chain_update(session_id)
        .chain_update(party_id.to_be_bytes());
    for point in big_a_i_poly {
        hasher.update(point.compress().as_bytes());
    }
    hasher.update(r_i);
    hasher.update(chain_code_id);
    hasher.finalize().into()
}

pub(crate) fn validate_input_messages<M: VrfKeygenMessage>(
    mut messages: Vec<M>,
    n: u8,
) -> Result<Vec<M>, VrfKeygenError> {
    if messages.len() != n as usize {
        return Err(VrfKeygenError::InvalidMsgCount);
    }
    messages.sort_by_key(|msg| msg.party_id());
    if messages
        .iter()
        .enumerate()
        .all(|(pid, msg)| msg.party_id() as usize == pid)
    {
        Ok(messages)
    } else {
        Err(VrfKeygenError::InvalidParticipantSet)
    }
}

pub fn verify_dlog_proofs(
    proofs: &[DLogProof],
    points: &[RistrettoPoint],
    dlog_sid: &SessionId,
    threshold: u8,
) -> bool {
    if proofs.len() != points.len() || proofs.len() != threshold as usize {
        return false;
    }
    proofs
        .iter()
        .zip(points)
        .all(|(proof, point)| proof.verify(dlog_sid, point))
}

pub fn compute_additive_public_shares(
    big_poly: &GroupPolynomial<RistrettoPoint>,
    n: u8,
) -> Vec<RistrettoPoint> {
    (0..n)
        .map(|j| {
            let public_d_j = big_poly.evaluate_at(&Scalar::from(u64::from(j) + 1));
            let coeff = lagrange_coeff(&j, 0..n);
            public_d_j * coeff
        })
        .collect()
}

pub fn lagrange_coeff(my_party_id: &u8, party_ids: impl IntoIterator<Item = u8>) -> Scalar {
    let mut coeff = Scalar::ONE;
    let x_i = Scalar::from(u64::from(*my_party_id) + 1);
    for party_id in party_ids {
        let x_j = Scalar::from(u64::from(party_id) + 1);
        if x_i != x_j {
            let sub = x_j - x_i;
            coeff *= x_j * Field::invert(&sub).unwrap();
        }
    }
    coeff
}

pub(crate) trait VrfKeygenMessage {
    fn party_id(&self) -> u8;
}

impl VrfKeygenMessage for super::messages::VrfKeygenMsg1 {
    fn party_id(&self) -> u8 {
        self.from_party
    }
}

impl VrfKeygenMessage for super::messages::VrfKeygenMsg2 {
    fn party_id(&self) -> u8 {
        self.from_party
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sl_mpc_mate::math::Polynomial;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn secret_types_wipe_on_drop() {
        // `ZeroizeOnDrop` implies a `Drop` impl, so these types cannot be `Copy`.
        assert_zeroize_on_drop::<P2pShare>();
        assert_zeroize_on_drop::<SecretPolynomial>();
    }

    #[test]
    fn secret_polynomial_matches_mate_polynomial() {
        let mut rng = rand::thread_rng();
        let secret = SecretPolynomial::random(&mut rng, 2);
        let reference: Polynomial<RistrettoPoint> =
            Polynomial::new(secret.iter().copied().collect());
        assert_eq!(secret.iter().count(), 3);
        assert_eq!(secret.commit().coeffs, reference.commit().coeffs);
        for x in 1u64..=5 {
            let x = Scalar::from(x);
            assert_eq!(secret.evaluate_at(&x), reference.evaluate_at(&x));
        }
    }

    #[test]
    fn lagrange_coeff_handles_party_id_255() {
        // Evaluation points are id + 1, so ids 254 and 255 map to 255 and 256.
        let ids = [254u8, 255];
        assert_eq!(lagrange_coeff(&254, ids), Scalar::from(256u64));
        assert_eq!(lagrange_coeff(&255, ids), -Scalar::from(255u64));
        // Coefficients of any quorum sum to 1.
        let sum: Scalar = ids.iter().map(|id| lagrange_coeff(id, ids)).sum();
        assert_eq!(sum, Scalar::ONE);
    }

    #[test]
    fn lagrange_coeff_matches_small_quorum() {
        // Points 1, 2, 3: coefficients at zero are 3, -3, 1.
        let ids = [0u8, 1, 2];
        assert_eq!(lagrange_coeff(&0, ids), Scalar::from(3u64));
        assert_eq!(lagrange_coeff(&1, ids), -Scalar::from(3u64));
        assert_eq!(lagrange_coeff(&2, ids), Scalar::ONE);
    }

    #[test]
    fn p2p_share_zeroize_clears_data() {
        let mut share = P2pShare::new(1, 2, [0xAB; P2P_SHARE_SIZE]);
        share.zeroize();
        assert_eq!(share.data, [0u8; P2P_SHARE_SIZE]);
    }
}
