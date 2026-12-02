// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

#[cfg(any(feature = "taproot", feature = "eddsa", feature = "redpallas"))]
use elliptic_curve::Group;

#[cfg(any(feature = "taproot", feature = "eddsa", feature = "redpallas"))]
use rand::{CryptoRng, Rng, RngCore};

use alloc::string::String;

use thiserror::Error;

#[cfg(any(feature = "taproot", feature = "eddsa", feature = "redpallas"))]
use zeroize::Zeroize;

use crate::common::utils::SessionId;

/// All random params needed for sign protocol.
///
/// # Single-use contract (AUDIT-003)
///
/// `k_i` is the signing nonce share. It is sampled once in
/// [`SignerParty::new`] and is committed to in round 1 (`R_i = k_i * G`),
/// before the session transcript (`final_sid`, challenge `e`) exists. It
/// therefore cannot be re-derived from the transcript the way other proof
/// nonces are, and it must never be used twice.
///
/// A `SignerParty` value (and any re-serialisation of it) must be processed
/// exactly once. Re-processing a stored `R0`/`R1` state with different
/// inbound messages produces two partial signatures under the same `k_i`
/// but different challenges, and a co-signer can recover the secret share
/// as `(s_i - s_i') / (e - e')`.
///
/// If persistence across process boundaries is unavoidable (e.g. an
/// air-gapped signer), the host must store the state in single-use,
/// rollback-protected storage (delete-on-read, monotonic sequence numbers
/// or equivalent) and must delete it after processing. The crate never
/// re-uses a state by itself: `process(self)` consumes the value, and the
/// entropy is zeroised on drop (including on error paths), but the crate
/// cannot detect a host handing the same serialised blob to `process`
/// twice.
///
/// `R2` alone is not covered by this attack: the stored commitment list
/// pins every peer's `R_j`, so replaying it cannot change the aggregate
/// `R`/`e`. The same single-use rule still applies to it.
#[cfg(any(feature = "taproot", feature = "eddsa", feature = "redpallas"))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SignEntropy<G: Group> {
    pub(crate) session_id: SessionId,
    pub(crate) k_i: G::Scalar,
    pub(crate) blind_factor: [u8; 32],
    pub(crate) seed: [u8; 32],
}

/// Manual `Zeroize` implementation: the curve scalars do not all implement
/// `zeroize::Zeroize` (e.g. `curve25519-dalek` without its `zeroize`
/// feature), so `k_i` is overwritten with the zero scalar instead. The
/// remaining fields are byte arrays and zeroise directly.
#[cfg(any(feature = "taproot", feature = "eddsa", feature = "redpallas"))]
impl<G: Group> Zeroize for SignEntropy<G> {
    fn zeroize(&mut self) {
        self.k_i = G::Scalar::default();
        self.session_id.zeroize();
        self.blind_factor.zeroize();
        self.seed.zeroize();
    }
}

/// Zeroise the nonce share and seeds when the entropy is dropped, including
/// on `Err` returns from `process(self)` (the value is consumed and then
/// dropped). Manual `Drop` is used instead of `ZeroizeOnDrop` because the
/// generic curve scalar does not implement `crate::zeroize::Zeroize`.
#[cfg(any(feature = "taproot", feature = "eddsa", feature = "redpallas"))]
impl<G: Group> Drop for SignEntropy<G> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(any(feature = "taproot", feature = "eddsa", feature = "redpallas"))]
impl<G: Group> SignEntropy<G> {
    /// Generate all the random values used in the sign protocol
    pub fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        Self {
            session_id: rng.gen(),
            blind_factor: rng.gen(),
            seed: rng.gen(),
            k_i: <G::Scalar as ff::Field>::random(rng),
        }
    }
}

/// Distributed key generation errors
#[derive(Error, Debug)]
pub enum SignError {
    #[error("Invalid party ids on messages list")]
    /// Invalid party ids on messages list
    InvalidParticipantSet,
    /// Party key not found
    #[error("Party key not found")]
    PartyKeyNotFound,
    #[error("Invalid input message count")]
    /// Invalid input message count
    InvalidMsgCount,
    #[error("Invalid party id, message from party not in id list")]
    /// Invalid party id
    UnexpectedPartyId,
    /// Received duplicate party id
    #[error("Received duplicate party id")]
    DuplicatePartyId,
    /// Received duplicate session id
    #[error("Received duplicate session id")]
    DuplicateSessionId,
    /// Invalid party ids
    #[error("Invalid party ids")]
    InvalidMsgPartyId,
    #[error("Wrong receipient, received message for party {0}, expected {1}")]
    /// Wrong receipient
    WrongReceipient(usize, usize),
    /// Already processed message from party
    #[error("Already processed message from party {0}")]
    AlreadyProcessed(usize),

    #[error("Invalid message")]
    /// Invalid message
    InvalidPlaintext,

    /// Decryption error
    #[error("Decryption error: {0}")]
    DecryptionError(String),

    /// Invalid commitment
    #[error("Invalid commitment from party {0}")]
    InvalidCommitment(u8),

    /// Invalid digest
    #[error("Invalid digest")]
    InvalidDigest,

    #[error("Invalid Big R_i, cannot be identity")]
    /// Invalid Big R_i, cannot be identity
    InvalidBigRi,

    /// Invalid DLog proof
    #[error("Invalid DLog proof from party {0}")]
    InvalidDLogProof(u8),

    /// A round message carries a session id that differs from ours
    #[error("Invalid session id from party {0}")]
    InvalidSessionId(u8),

    /// Math error
    #[error("Math error: {0}")]
    MathError(String),

    #[error("Invalid signature")]
    InvalidSignature,
    #[error("Invalid threshold")]
    InvalidThreshold,
    #[error("Invalid derivation")]
    InvalidKeyDerivation,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "eddsa")]
    #[test]
    fn sign_entropy_zeroize_clears_nonce_and_seeds() {
        use curve25519_dalek::{EdwardsPoint, Scalar};

        let mut rng = rand::thread_rng();
        let mut entropy = SignEntropy::<EdwardsPoint>::generate(&mut rng);

        assert_ne!(entropy.k_i, Scalar::ZERO);
        assert!(entropy.seed.iter().any(|&b| b != 0));

        entropy.zeroize();

        assert_eq!(entropy.k_i, Scalar::ZERO);
        assert_eq!(entropy.seed, [0u8; 32]);
        assert_eq!(entropy.blind_factor, [0u8; 32]);
        assert_eq!(entropy.session_id, [0u8; 32]);
    }
}
