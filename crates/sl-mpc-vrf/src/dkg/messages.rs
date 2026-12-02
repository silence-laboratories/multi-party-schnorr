// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

use alloc::vec::Vec;

use curve25519_dalek::{RistrettoPoint, Scalar};
use zeroize::Zeroize;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::crypto::{DLogProof, HashBytes, P2pShare, SessionId};

/// Round-1 commitment. Delivery: broadcast, signed only.
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Clone, Copy)]
pub struct VrfKeygenMsg1 {
    pub from_party: u8,
    pub session_id: SessionId,
    pub commitment: HashBytes,
}

/// Round-2 opening for a single recipient.
///
/// Delivery: peer-to-peer, encrypted to `to_party` and signed by `from_party`.
/// Public fields (`r_i`, `chain_code_id`, polynomial, dlog proofs) may be duplicated per recipient.
/// `share` is plaintext Shamir material for `to_party` only; the host must encrypt
/// this message to that party (do not broadcast one blob containing every share).
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Clone)]
pub struct VrfKeygenMsg2 {
    pub from_party: u8,
    pub to_party: u8,
    pub session_id: SessionId,
    pub r_i: [u8; 32],
    pub chain_code_id: [u8; 32],
    pub big_a_i_poly: Vec<RistrettoPoint>,
    pub share: P2pShare,
    pub dlog_proofs_i: Vec<DLogProof>,
}

/// Ristretto VRF key share after DKG (includes additive public shares for VRF eval).
///
/// **Secret.** `d_i` is wiped on drop. Clones and serialized copies are the caller's
/// responsibility: keep them in encrypted storage and drop them as soon as possible.
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Clone)]
pub struct VrfKeyshare {
    pub threshold: u8,
    pub total_parties: u8,
    pub party_id: u8,
    pub(crate) d_i: Scalar,
    pub public_key: RistrettoPoint,
    pub(crate) party_public_shares: Vec<RistrettoPoint>,
    pub key_id: [u8; 32],
    pub root_chain_code: [u8; 32],
    pub final_session_id: SessionId,
}

impl Drop for VrfKeyshare {
    fn drop(&mut self) {
        self.d_i.zeroize();
    }
}

impl VrfKeyshare {
    pub fn public_key(&self) -> &RistrettoPoint {
        &self.public_key
    }

    pub fn shamir_share(&self) -> &curve25519_dalek::Scalar {
        &self.d_i
    }

    pub fn party_public_share(&self) -> &RistrettoPoint {
        &self.party_public_shares[self.party_id as usize]
    }

    pub fn party_public_shares(&self) -> &[RistrettoPoint] {
        &self.party_public_shares
    }
}
