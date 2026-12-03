// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

use alloc::{vec, vec::Vec};

use crate::crypto::calculate_final_session_id_pairs;
use curve25519_dalek::{RistrettoPoint, Scalar};
use elliptic_curve::Group;
use rand::{CryptoRng, Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use sl_mpc_mate::math::GroupPolynomial;
use zeroize::{Zeroize, Zeroizing};

use super::{
    crypto::{
        compute_additive_public_shares, hash_commitment, validate_input_messages,
        verify_dlog_proofs, DLogProof, P2pShare, SecretPolynomial, P2P_SHARE_SIZE,
    },
    error::VrfKeygenError,
    messages::{VrfKeygenMsg1, VrfKeygenMsg2, VrfKeyshare},
};

/// Party metadata for VRF DKG (zero ranks, evaluation points `party_id + 1`).
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone)]
pub struct Party {
    pub t: u8,
    pub party_id: u8,
    pub total_parties: u8,
}

impl Party {
    pub fn new(total_parties: u8, t: u8, party_id: u8) -> Self {
        Self {
            t,
            party_id,
            total_parties,
        }
    }
}

/// Key material and round state for Shamir VRF DKG on Ristretto (Protocol 12).
///
/// **Secret.** With the `serde` feature the serialized state contains the dealing polynomial and
/// every plaintext share; store it only in encrypted, access-controlled storage. Secrets are wiped
/// when the context is dropped and after a successful [`Context::round2_in`].
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Context {
    party: Party,

    session_id: [u8; 32],
    nonce_seed: [u8; 32],

    polynomial: SecretPolynomial,
    r_i: [u8; 32],
    chain_code_id: [u8; 32],

    big_a_i: GroupPolynomial<RistrettoPoint>,
    c_i_j: Vec<P2pShare>,
    commitment: [u8; 32],

    final_session_id: [u8; 32],
    commitment_list: Vec<[u8; 32]>,
    sid_i_list: Vec<[u8; 32]>,

    msg1_generated: bool,
    round1_complete: bool,
    round2_complete: bool,
}

impl Drop for Context {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

impl Context {
    /// Wipe the dealing polynomial, outgoing shares and per-session secrets.
    fn wipe_secrets(&mut self) {
        self.polynomial.zeroize();
        self.nonce_seed.zeroize();
        self.chain_code_id.zeroize();
        self.c_i_j.zeroize();
    }

    pub fn new<R: RngCore + CryptoRng>(party: Party, rng: &mut R) -> Result<Self, VrfKeygenError> {
        if party.party_id >= party.total_parties {
            return Err(VrfKeygenError::InvalidPid);
        }
        if party.t < 2 || party.t > party.total_parties {
            return Err(VrfKeygenError::InvalidT);
        }

        let t = party.t;
        Ok(Self {
            party,
            session_id: rng.gen(),
            nonce_seed: rng.gen(),
            polynomial: SecretPolynomial::random(rng, (t - 1) as usize),
            r_i: rng.gen(),
            chain_code_id: rng.gen(),
            big_a_i: GroupPolynomial::new(vec![]),
            c_i_j: Vec::new(),
            commitment: [0u8; 32],
            final_session_id: [0u8; 32],
            commitment_list: Vec::new(),
            sid_i_list: Vec::new(),
            msg1_generated: false,
            round1_complete: false,
            round2_complete: false,
        })
    }

    pub fn party_id(&self) -> u8 {
        self.party.party_id
    }

    /// Round 1 outbound: sample polynomial commitments and plaintext P2P shares.
    ///
    /// Delivery of the returned commitment: broadcast, signed only.
    pub fn round1_out<R: RngCore + CryptoRng>(
        &mut self,
        _rng: &mut R,
    ) -> Result<VrfKeygenMsg1, VrfKeygenError> {
        let big_a_i = self.polynomial.commit();
        let n = self.party.total_parties;

        let c_i_j = (0..n)
            .map(|receiver_pid| {
                let mut d_i = self
                    .polynomial
                    .evaluate_at(&Scalar::from(u64::from(receiver_pid) + 1));

                let mut data = [0u8; P2P_SHARE_SIZE];
                data[..32].copy_from_slice(d_i.as_bytes());
                data[32..].copy_from_slice(&self.chain_code_id);
                d_i.zeroize();

                let share = P2pShare::new(self.party.party_id, receiver_pid, data);
                data.zeroize();
                Ok(share)
            })
            .collect::<Result<Vec<_>, VrfKeygenError>>()?;

        let commitment = hash_commitment(
            &self.session_id,
            self.party.party_id,
            &big_a_i.coeffs,
            &self.r_i,
            &self.chain_code_id,
        );

        self.big_a_i = big_a_i;
        self.c_i_j = c_i_j;
        self.commitment = commitment;
        self.msg1_generated = true;

        Ok(VrfKeygenMsg1 {
            from_party: self.party.party_id,
            session_id: self.session_id,
            commitment,
        })
    }

    /// Round 1 inbound: `messages` must include this party's round-1 message.
    ///
    /// Inbound messages are the signed round-1 broadcast. Returns one opening
    /// per party (including self). Delivery of each returned message:
    /// peer-to-peer, encrypted to that recipient and signed by this sender.
    /// Each message contains only that recipient's Shamir share.
    ///
    /// The returned messages are **secret per recipient**: never broadcast the `Vec` or send a
    /// message over a channel other than the one encrypted to its `to_party`.
    pub fn round1_in<R: RngCore + CryptoRng>(
        &mut self,
        _rng: &mut R,
        messages: Vec<VrfKeygenMsg1>,
    ) -> Result<Vec<VrfKeygenMsg2>, VrfKeygenError> {
        if !self.msg1_generated || self.round1_complete {
            return Err(VrfKeygenError::InvalidState);
        }
        if messages.len() != self.party.total_parties as usize {
            return Err(VrfKeygenError::InvalidMsgCount);
        }

        let messages = validate_input_messages(messages, self.party.total_parties)?;
        let n = self.party.total_parties as usize;

        let mut sid_i_list = Vec::with_capacity(n);
        let mut commitment_list = Vec::with_capacity(n);

        for message in &messages {
            if message.from_party == self.party.party_id
                && (self.session_id != message.session_id || self.commitment != message.commitment)
            {
                return Err(VrfKeygenError::Abort("invalid own round-1 message"));
            }
            sid_i_list.push(message.session_id);
            commitment_list.push(message.commitment);
        }

        let pairs: Vec<_> = messages
            .iter()
            .map(|m| (m.from_party, m.session_id))
            .collect();
        // Bind every sender's round-1 commitment into the final session id, so two
        // parties that received different commitments from one sender derive different
        // ids and reject each other's round-2 messages.
        let mut extra: Vec<&[u8]> = Vec::with_capacity(n + 1);
        extra.push(b"SL-VRF-DKG-Commitments");
        extra.extend(commitment_list.iter().map(|c| c.as_slice()));
        let final_sid = calculate_final_session_id_pairs(pairs, &extra);

        let dlog_sid: [u8; 32] = Sha256::new()
            .chain_update(b"SL-EDDSA-DLOG-PROOF")
            .chain_update(final_sid)
            .chain_update((self.party.party_id as u32).to_be_bytes())
            .chain_update(b"DLOG-PROOF-1-SID")
            .finalize()
            .into();

        // Bind DLog nonces to the transcript (session_id entropy ‖ final_sid),
        // matching multi-party-schnorr keygen / sign — do not use a host RNG
        // that can be replayed across different participant SID sets.
        let nonce_seed: [u8; 32] = Sha256::new()
            .chain_update(b"SL-VRF-DKG-DLog-Nonce")
            .chain_update(self.nonce_seed)
            .chain_update(final_sid)
            .finalize()
            .into();
        self.nonce_seed.zeroize();
        let mut proof_rng = ChaCha20Rng::from_seed(nonce_seed);

        let dlog_proofs: Vec<DLogProof> = self
            .polynomial
            .iter()
            .map(|coeff| DLogProof::prove(&dlog_sid, coeff, &mut proof_rng))
            .collect();

        self.final_session_id = final_sid;
        self.commitment_list = commitment_list;
        self.sid_i_list = sid_i_list;
        self.round1_complete = true;

        Ok((0..self.party.total_parties)
            .map(|to_party| VrfKeygenMsg2 {
                from_party: self.party.party_id,
                to_party,
                session_id: final_sid,
                r_i: self.r_i,
                chain_code_id: self.chain_code_id,
                big_a_i_poly: self.big_a_i.coeffs.clone(),
                share: self.c_i_j[to_party as usize].clone(),
                dlog_proofs_i: dlog_proofs.clone(),
            })
            .collect())
    }

    /// Round 2 inbound: one opening from each party, all addressed to this party.
    ///
    /// Each inbound message was peer-to-peer, encrypted to this party and signed
    /// by its sender.
    ///
    /// A successful call completes the context: it wipes the dealing secrets and every
    /// further call returns [`VrfKeygenError::InvalidState`]. A failed call leaves the context
    /// unchanged so the host can retry with corrected messages.
    pub fn round2_in(
        &mut self,
        messages: Vec<VrfKeygenMsg2>,
    ) -> Result<VrfKeyshare, VrfKeygenError> {
        if !self.round1_complete || self.round2_complete {
            return Err(VrfKeygenError::InvalidState);
        }
        let messages = validate_input_messages(messages, self.party.total_parties)?;

        for msg in &messages {
            if msg.to_party != self.party.party_id {
                return Err(VrfKeygenError::InvalidParticipantSet);
            }
            if msg.session_id != self.final_session_id {
                return Err(VrfKeygenError::InvalidParticipantSet);
            }

            let party_id = msg.from_party;
            let sid = self.sid_i_list[party_id as usize];
            let commitment = self.commitment_list[party_id as usize];
            let commit_hash = hash_commitment(
                &sid,
                party_id,
                &msg.big_a_i_poly,
                &msg.r_i,
                &msg.chain_code_id,
            );
            if commit_hash != commitment {
                return Err(VrfKeygenError::ProofError);
            }

            let dlog_sid: [u8; 32] = Sha256::new()
                .chain_update(b"SL-EDDSA-DLOG-PROOF")
                .chain_update(self.final_session_id)
                .chain_update((party_id as u32).to_be_bytes())
                .chain_update(b"DLOG-PROOF-1-SID")
                .finalize()
                .into();

            if !verify_dlog_proofs(
                &msg.dlog_proofs_i,
                &msg.big_a_i_poly,
                &dlog_sid,
                self.party.t,
            ) {
                return Err(VrfKeygenError::ProofError);
            }
        }

        let mut d_i_vals: Zeroizing<Vec<Scalar>> =
            Zeroizing::new(Vec::with_capacity(messages.len()));
        let mut chain_code_sids: Vec<[u8; 32]> = Vec::with_capacity(messages.len());

        for msg in &messages {
            let share = &msg.share;
            if share.sender_pid != msg.from_party || share.receiver_pid != self.party.party_id {
                return Err(VrfKeygenError::InvalidParticipantSet);
            }

            let plaintext = Zeroizing::new(share.data);
            if plaintext[32..] != msg.chain_code_id {
                return Err(VrfKeygenError::ProofError);
            }
            let mut scalar_bytes = Zeroizing::new([0u8; 32]);
            scalar_bytes.copy_from_slice(&plaintext[..32]);
            let d_i = Option::from(Scalar::from_canonical_bytes(*scalar_bytes))
                .ok_or(VrfKeygenError::InvalidDiPlaintext)?;

            d_i_vals.push(d_i);
            chain_code_sids.push(plaintext[32..].try_into().unwrap());
        }

        let mut d_i_share: Scalar = d_i_vals.iter().sum();

        let mut chain_hasher = Sha256::new();
        chain_hasher.update(b"SL-Keygen-ChainCode");
        for sid in chain_code_sids {
            chain_hasher.update(sid);
        }
        let root_chain_code: [u8; 32] = chain_hasher.finalize().into();

        let empty_poly = (0..self.party.t)
            .map(|_| RistrettoPoint::identity())
            .collect();
        let mut big_a_poly = GroupPolynomial::new(empty_poly);

        for msg in &messages {
            big_a_poly.add_mut(&msg.big_a_i_poly);

            let d_i = d_i_vals[msg.from_party as usize];
            let expected = RistrettoPoint::mul_base(&d_i);
            let calc = GroupPolynomial::new(msg.big_a_i_poly.clone())
                .evaluate_at(&Scalar::from(u64::from(self.party.party_id) + 1));

            if expected != calc {
                return Err(VrfKeygenError::Abort(
                    "invalid d_i share for sender polynomial",
                ));
            }
        }

        let public_key = big_a_poly.get_constant();
        let party_public_shares =
            compute_additive_public_shares(&big_a_poly, self.party.total_parties);

        let expected = RistrettoPoint::mul_base(&d_i_share);
        let calc = big_a_poly.evaluate_at(&Scalar::from(u64::from(self.party.party_id) + 1));
        if expected != calc {
            return Err(VrfKeygenError::Abort("invalid combined d_i share"));
        }

        let key_id: [u8; 32] = Sha256::digest(public_key.compress().as_bytes()).into();

        let keyshare = VrfKeyshare {
            threshold: self.party.t,
            total_parties: self.party.total_parties,
            party_id: self.party.party_id,
            d_i: d_i_share,
            public_key,
            party_public_shares,
            key_id,
            root_chain_code,
            final_session_id: self.final_session_id,
        };
        d_i_share.zeroize();

        // One keyshare per context: wipe the dealing secrets and refuse further calls.
        self.round2_complete = true;
        self.wipe_secrets();
        Ok(keyshare)
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub fn init_states(n: u8, t: u8) -> Vec<Context> {
        let mut rng = rand::thread_rng();
        (0..n)
            .map(|party_id| Context::new(Party::new(n, t, party_id), &mut rng).unwrap())
            .collect()
    }

    pub fn vrf_dkg_inner(mut parties: Vec<Context>) -> Vec<VrfKeyshare> {
        let mut rng = rand::thread_rng();

        let msg1: Vec<VrfKeygenMsg1> = parties
            .iter_mut()
            .map(|p| p.round1_out(&mut rng).unwrap())
            .collect();

        let msg2: Vec<VrfKeygenMsg2> = parties
            .iter_mut()
            .flat_map(|party| {
                let mut messages: Vec<VrfKeygenMsg1> = msg1
                    .iter()
                    .filter(|msg| msg.from_party != party.party_id())
                    .cloned()
                    .collect();
                let own = msg1
                    .iter()
                    .find(|m| m.from_party == party.party_id())
                    .unwrap()
                    .clone();
                messages.push(own);
                party.round1_in(&mut rng, messages).unwrap()
            })
            .collect();

        parties
            .iter_mut()
            .map(|party| {
                let batch: Vec<VrfKeygenMsg2> = msg2
                    .iter()
                    .filter(|msg| msg.to_party == party.party_id())
                    .cloned()
                    .collect();
                assert!(batch.iter().all(|msg| {
                    msg.to_party == party.party_id() && msg.share.receiver_pid == party.party_id()
                }));
                party.round2_in(batch).unwrap()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use curve25519_dalek::RistrettoPoint;

    use super::test_support::{init_states, vrf_dkg_inner};
    use super::VrfKeyshare;
    use super::{Context, Party};
    use crate::dkg::VrfKeygenMsg2;
    use alloc::vec;

    fn assert_shared_vrf_state(shares: &[VrfKeyshare]) {
        let reference = &shares[0];
        let pk = reference.public_key();
        let chain = reference.root_chain_code;
        let key_id = reference.key_id;
        let final_sid = reference.final_session_id;
        let additive_shares = reference.party_public_shares();

        for share in &shares[1..] {
            assert_eq!(share.public_key(), pk);
            assert_eq!(share.root_chain_code, chain);
            assert_eq!(share.key_id, key_id);
            assert_eq!(share.final_session_id, final_sid);
            assert_eq!(share.party_public_shares(), additive_shares);
        }

        let sum: RistrettoPoint = additive_shares.iter().sum();
        assert_eq!(sum, *pk);
    }

    #[test]
    fn vrf_dkg_3_out_of_3() {
        let shares = vrf_dkg_inner(init_states(3, 3));
        assert_eq!(shares.len(), 3);
        assert_shared_vrf_state(&shares);
    }

    #[test]
    fn vrf_dkg_2_out_of_3() {
        let shares = vrf_dkg_inner(init_states(3, 2));
        assert_eq!(shares.len(), 3);
        assert_shared_vrf_state(&shares);
    }

    #[test]
    fn vrf_dkg_round2_rejects_foreign_shares() {
        let mut rng = rand::thread_rng();
        let mut parties = init_states(3, 2);
        let msg1: Vec<_> = parties
            .iter_mut()
            .map(|p| p.round1_out(&mut rng).unwrap())
            .collect();
        let all_msg2: Vec<_> = parties
            .iter_mut()
            .flat_map(|party| {
                let messages = msg1.clone();
                party.round1_in(&mut rng, messages).unwrap()
            })
            .collect();

        let foreign: Vec<_> = (0..3)
            .map(|from| {
                all_msg2
                    .iter()
                    .find(|m| m.from_party == from && m.to_party != parties[0].party_id())
                    .unwrap()
                    .clone()
            })
            .collect();
        assert_eq!(foreign.len(), 3);
        assert!(foreign.iter().all(|m| m.to_party != parties[0].party_id()));

        match parties[0].round2_in(foreign) {
            Ok(_) => panic!("Round2 in foreign should have panicked"),
            Err(err) => {
                assert_eq!(err, super::VrfKeygenError::InvalidParticipantSet)
            }
        }
    }

    #[test]
    fn vrf_dkg_round2_rejects_tampered_chain_code() {
        let mut rng = rand::thread_rng();
        let mut parties = init_states(3, 2);
        let msg1: Vec<_> = parties
            .iter_mut()
            .map(|p| p.round1_out(&mut rng).unwrap())
            .collect();
        let all_msg2: Vec<_> = parties
            .iter_mut()
            .flat_map(|party| party.round1_in(&mut rng, msg1.clone()).unwrap())
            .collect();

        let pid = parties[0].party_id();
        let mut batch: Vec<_> = all_msg2
            .iter()
            .filter(|msg| msg.to_party == pid)
            .cloned()
            .collect();
        batch[0].share.data[32] ^= 1;

        match parties[0].round2_in(batch) {
            Ok(_) => panic!("Party should be a tampered chain"),
            Err(err) => {
                assert_eq!(err, super::VrfKeygenError::ProofError)
            }
        }
    }

    #[test]
    fn vrf_dkg_rejects_round1_equivocation() {
        let mut rng = rand::thread_rng();
        let mut a0 = Context::new(Party::new(3, 2, 0), &mut rng).unwrap();
        let mut b0 = Context::new(Party::new(3, 2, 0), &mut rng).unwrap();
        // Malicious dealer: same session id, different polynomial and commitment.
        b0.session_id = a0.session_id;
        let mut p1 = Context::new(Party::new(3, 2, 1), &mut rng).unwrap();
        let mut p2 = Context::new(Party::new(3, 2, 2), &mut rng).unwrap();

        let ma = a0.round1_out(&mut rng).unwrap();
        let mb = b0.round1_out(&mut rng).unwrap();
        let m1 = p1.round1_out(&mut rng).unwrap();
        let m2 = p2.round1_out(&mut rng).unwrap();
        assert_ne!(ma.commitment, mb.commitment);

        // Party 1 sees the dealer's first commitment, party 2 sees the second.
        let view_a = vec![ma, m1, m2];
        let view_b = vec![mb, m1, m2];
        let out_a0 = a0.round1_in(&mut rng, view_a.clone()).unwrap();
        let out_b0 = b0.round1_in(&mut rng, view_b.clone()).unwrap();
        let out_p1 = p1.round1_in(&mut rng, view_a).unwrap();
        let out_p2 = p2.round1_in(&mut rng, view_b).unwrap();

        let pick = |outs: [&Vec<VrfKeygenMsg2>; 3], to: u8| -> Vec<VrfKeygenMsg2> {
            outs.iter()
                .map(|o| o.iter().find(|m| m.to_party == to).unwrap().clone())
                .collect()
        };
        assert!(p1.round2_in(pick([&out_a0, &out_p1, &out_p2], 1)).is_err());
        assert!(p2.round2_in(pick([&out_b0, &out_p1, &out_p2], 2)).is_err());
    }

    #[test]
    fn vrf_dkg_round2_cannot_be_reentered() {
        let mut rng = rand::thread_rng();
        let mut parties = init_states(3, 2);
        let msg1: Vec<_> = parties
            .iter_mut()
            .map(|p| p.round1_out(&mut rng).unwrap())
            .collect();
        let all_msg2: Vec<_> = parties
            .iter_mut()
            .flat_map(|party| party.round1_in(&mut rng, msg1.clone()).unwrap())
            .collect();

        let batch: Vec<_> = all_msg2
            .iter()
            .filter(|m| m.to_party == 0)
            .cloned()
            .collect();

        // A failed call does not consume the context.
        let mut bad = batch.clone();
        bad[0].share.data[32] ^= 1;
        assert_eq!(
            parties[0].round2_in(bad).err(),
            Some(super::VrfKeygenError::ProofError)
        );

        assert!(parties[0].round2_in(batch.clone()).is_ok());
        assert_eq!(
            parties[0].round2_in(batch).err(),
            Some(super::VrfKeygenError::InvalidState)
        );
        // Dealing secrets are gone after completion.
        assert!(parties[0]
            .polynomial
            .iter()
            .all(|c| *c == curve25519_dalek::Scalar::ZERO));
        assert!(parties[0].c_i_j.is_empty());
    }
}
