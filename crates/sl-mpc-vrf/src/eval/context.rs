// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

use alloc::{vec, vec::Vec};

use curve25519_dalek::{RistrettoPoint, Scalar};
use elliptic_curve::{group::GroupEncoding, subtle::ConstantTimeEq, Group};
use rand::{CryptoRng, Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{digest::Update, Digest, Sha256};
use sl_mpc_derive::{
    impls::ristretto::VrfGroup,
    math::{get_lagrange_coeff, participant_public_share},
    ro_hash_string, ED25519_VRF_OUTPUT_BITS,
};
use zeroize::Zeroize;

use crate::{
    crypto::{calculate_final_session_id_pairs, hash_consistency, validate_input_messages},
    dh_tuple::{dh_tuple_transcript, DhTuplePoints, DhTupleProof},
    messages::{VrfMsg0, VrfMsg1},
    types::{SessionId, VrfError},
};

/// Output of a successful MPC VRF evaluation.
#[derive(Clone)]
pub struct VrfOutput {
    pub output: Vec<u8>,
    pub session_id: SessionId,
    pub pid_list: Vec<u8>,
}

/// Key material and round state for MPC VRF evaluation.
///
/// **Secret.** Holds the Shamir share and the proof-nonce seed, both wiped on drop. Not `Clone`:
/// with the `serde` feature the serialized state is equally secret and must be stored encrypted.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Context {
    party_id: u8,
    threshold: u8,
    total_parties: u8,
    message: Vec<u8>,
    output_bits: usize,
    /// Optional purpose label mixed into the output and the consistency hash.
    purpose: Option<Vec<u8>>,
    shamir_share: Scalar,
    public_key: RistrettoPoint,
    party_public_shares: Vec<RistrettoPoint>,

    session_id: SessionId,
    seed: [u8; 32],
    /// When set (e.g. `keyshare-session-id` in multi-party-schnorr), mixed into the eval SID.
    keygen_session_id: Option<SessionId>,

    h_con: [u8; 32],
    final_session_id: SessionId,
    pid_list: Vec<u8>,
    m_point: RistrettoPoint,

    msg0_generated: bool,
    round0_complete: bool,
}

impl Drop for Context {
    fn drop(&mut self) {
        self.shamir_share.zeroize();
        self.seed.zeroize();
    }
}

impl Context {
    #[allow(clippy::too_many_arguments)]
    pub fn new<R: RngCore + CryptoRng>(
        party_id: u8,
        threshold: u8,
        total_parties: u8,
        message: Vec<u8>,
        shamir_share: Scalar,
        public_key: RistrettoPoint,
        party_public_shares: Vec<RistrettoPoint>,
        rng: &mut R,
    ) -> Result<Self, VrfError> {
        Self::new_with_output_bits(
            party_id,
            threshold,
            total_parties,
            message,
            ED25519_VRF_OUTPUT_BITS,
            shamir_share,
            public_key,
            party_public_shares,
            None,
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_output_bits<R: RngCore + CryptoRng>(
        party_id: u8,
        threshold: u8,
        total_parties: u8,
        message: Vec<u8>,
        output_bits: usize,
        shamir_share: Scalar,
        public_key: RistrettoPoint,
        party_public_shares: Vec<RistrettoPoint>,
        keygen_session_id: Option<SessionId>,
        rng: &mut R,
    ) -> Result<Self, VrfError> {
        if party_id >= total_parties {
            return Err(VrfError::InvalidKeyshare);
        }
        if party_public_shares.len() != total_parties as usize {
            return Err(VrfError::InvalidKeyshare);
        }
        if (threshold < 2) || (threshold > total_parties) {
            return Err(VrfError::InvalidKeyshare);
        }
        Ok(Self {
            party_id,
            threshold,
            total_parties,
            message,
            output_bits,
            purpose: None,
            shamir_share,
            public_key,
            party_public_shares,
            session_id: rng.gen(),
            seed: rng.gen(),
            keygen_session_id,
            h_con: [0u8; 32],
            final_session_id: [0u8; 32],
            pid_list: Vec::new(),
            m_point: RistrettoPoint::identity(),
            msg0_generated: false,
            round0_complete: false,
        })
    }

    /// Bind the evaluation to a purpose label (AUDIT-207).
    ///
    /// Without a purpose the output is `RO(z)` (the specification's VRF output), so two uses of
    /// one VRF key that share `message` and `output_bits` produce the same bytes. With a purpose
    /// the output is `RO(label ‖ purpose ‖ output_bits ‖ z)` and the label is part of the
    /// round-0 consistency hash, so every evaluator must use the same purpose or the run aborts.
    /// The default (no purpose) output is unchanged.
    ///
    /// Must be called before [`Context::round0_out`]; `purpose` must not be empty.
    pub fn with_purpose(mut self, purpose: Vec<u8>) -> Result<Self, VrfError> {
        if self.msg0_generated || purpose.is_empty() {
            return Err(VrfError::InvalidState);
        }
        self.purpose = Some(purpose);
        Ok(self)
    }

    pub fn party_id(&self) -> u8 {
        self.party_id
    }

    pub fn h_con(&self) -> &[u8; 32] {
        &self.h_con
    }

    pub fn final_session_id(&self) -> &SessionId {
        &self.final_session_id
    }

    pub fn pid_list(&self) -> &[u8] {
        &self.pid_list
    }

    /// Round 0 outbound: consistency hash and session id contribution.
    pub fn round0_out(&mut self) -> Result<VrfMsg0, VrfError> {
        let vrf_ki = get_lagrange_coeff::<RistrettoPoint>(&self.party_id, 0..self.total_parties)
            * self.shamir_share;
        let ki = self.party_public_shares[self.party_id as usize];
        let expected_ki = RistrettoPoint::generator() * vrf_ki;
        if !bool::from(expected_ki.ct_eq(&ki)) {
            return Err(VrfError::InvalidLocalKey);
        }

        let mut sum_k = RistrettoPoint::identity();
        for share in &self.party_public_shares {
            sum_k += *share;
        }
        if !bool::from(sum_k.ct_eq(&self.public_key)) {
            return Err(VrfError::InvalidPublicShares);
        }

        self.h_con = hash_consistency(
            &self.public_key,
            &self.party_public_shares,
            &self.message,
            self.output_bits,
            self.purpose.as_deref(),
        );
        self.msg0_generated = true;

        Ok(VrfMsg0 {
            from_party: self.party_id,
            session_id: self.session_id,
            h_con: self.h_con,
        })
    }

    /// Round 0 inbound: `messages` must include this party's round-0 message.
    ///
    /// When `quorum` is `None`, exactly `threshold` messages are required.
    /// When `quorum` is `Some`, senders must match that party-id set exactly.
    pub fn round0_in(
        &mut self,
        messages: Vec<VrfMsg0>,
        quorum: Option<&[u8]>,
    ) -> Result<VrfMsg1, VrfError> {
        if !self.msg0_generated || self.round0_complete {
            return Err(VrfError::InvalidState);
        }

        let mut messages = messages;
        messages.sort_by_key(|m| m.from_party);

        if let Some(quorum) = quorum {
            if quorum.len() != self.threshold as usize {
                return Err(VrfError::InvalidParticipantSet);
            }
            if messages.len() != quorum.len() {
                return Err(VrfError::InvalidMsgCount);
            }
            let mut expected = quorum.to_vec();
            expected.sort_unstable();
            expected.dedup();
            if expected.len() != quorum.len()
                || expected
                    .last()
                    .is_some_and(|&pid| pid >= self.total_parties)
            {
                return Err(VrfError::InvalidParticipantSet);
            }
            let mut actual: Vec<u8> = messages.iter().map(|m| m.from_party).collect();
            actual.sort_unstable();
            if actual != expected {
                return Err(VrfError::InvalidParticipantSet);
            }
        } else if messages.len() != self.threshold as usize {
            return Err(VrfError::InvalidMsgCount);
        }

        let local_msg = messages
            .iter()
            .find(|msg| msg.from_party == self.party_id)
            .ok_or(VrfError::InvalidParticipantSet)?;

        if local_msg.session_id != self.session_id {
            return Err(VrfError::InvalidParticipantSet);
        }

        let mut party_ids: Vec<u8> = messages.iter().map(|m| m.from_party).collect();
        party_ids.sort_unstable();
        party_ids.dedup();
        if party_ids.len() != messages.len() {
            return Err(VrfError::InvalidParticipantSet);
        }

        for msg in &messages {
            if msg.from_party >= self.total_parties {
                return Err(VrfError::InvalidMsgPartyId);
            }
            if msg.h_con != self.h_con {
                return Err(VrfError::ConsistencyHashMismatch(msg.from_party));
            }
        }

        let pairs: Vec<_> = messages
            .iter()
            .map(|m| (m.from_party, m.session_id))
            .collect();
        let extra = self.session_id_extra();
        self.final_session_id = calculate_final_session_id_pairs(pairs, &extra);
        self.pid_list = party_ids;

        self.m_point = RistrettoPoint::hash_vrf_message(&[self.message.as_slice()])
            .map_err(|_| VrfError::HashToCurve)?;

        let coeff =
            get_lagrange_coeff::<RistrettoPoint>(&self.party_id, self.pid_list.iter().copied());
        let vrf_ki = coeff * self.shamir_share;
        let party_ki = RistrettoPoint::generator() * vrf_ki;

        let aux = (self.party_id as u32).to_be_bytes();
        // Bind proof nonces to the transcript so a replayed/cloned Context with a
        // different final_session_id cannot reuse r under a new Fiat–Shamir e.
        let mut proof_rng = dh_tuple_proof_rng(&self.seed, &self.final_session_id, &self.pid_list);
        let z_i = self.m_point * vrf_ki;
        let mut transcript = dh_tuple_transcript(&self.final_session_id, &aux);
        let pi = DhTupleProof::prove(
            DhTuplePoints {
                g: &RistrettoPoint::generator(),
                q: &self.m_point,
                a: &party_ki,
                b: &z_i,
            },
            &vrf_ki,
            &mut transcript,
            &mut proof_rng,
        );

        self.round0_complete = true;

        Ok(VrfMsg1 {
            from_party: self.party_id,
            session_id: self.final_session_id,
            z_i: z_i.compress().to_bytes().to_vec(),
            pi,
        })
    }

    /// Round 1 inbound: verify partial points and derive the VRF output.
    pub fn round1_in(&self, messages: Vec<VrfMsg1>) -> Result<VrfOutput, VrfError> {
        if !self.round0_complete {
            return Err(VrfError::InvalidState);
        }
        let messages = validate_input_messages(messages, &self.pid_list)?;

        let g = RistrettoPoint::generator();
        let mut z = RistrettoPoint::identity();

        for msg in &messages {
            if msg.from_party >= self.total_parties {
                return Err(VrfError::InvalidMsgPartyId);
            }
            if msg.session_id != self.final_session_id {
                return Err(VrfError::InvalidDhProof(msg.from_party));
            }
            let z_j = decode_point(&msg.z_i).ok_or(VrfError::InvalidZ(msg.from_party))?;
            if !RistrettoPoint::is_valid_partial_vrf_point(&z_j) {
                return Err(VrfError::InvalidZ(msg.from_party));
            }

            let aux = (msg.from_party as u32).to_be_bytes();
            let k_j = participant_public_share(
                &self.party_public_shares[msg.from_party as usize],
                msg.from_party,
                self.total_parties,
                self.pid_list.iter().copied(),
            );
            let mut transcript = dh_tuple_transcript(&self.final_session_id, &aux);
            if !msg.pi.verify(
                DhTuplePoints {
                    g: &g,
                    q: &self.m_point,
                    a: &k_j,
                    b: &z_j,
                },
                &mut transcript,
            ) {
                return Err(VrfError::InvalidDhProof(msg.from_party));
            }

            z += z_j;
        }

        let output = match self.purpose.as_deref() {
            None => ro_hash_string(&[z.compress().as_bytes()], self.output_bits),
            Some(purpose) => ro_hash_string(
                &[
                    b"SL-VRF-Output",
                    purpose,
                    &(self.output_bits as u64).to_be_bytes(),
                    z.compress().as_bytes(),
                ],
                self.output_bits,
            ),
        };

        Ok(VrfOutput {
            output,
            session_id: self.final_session_id,
            pid_list: self.pid_list.clone(),
        })
    }

    fn session_id_extra(&self) -> Vec<&[u8]> {
        match self.keygen_session_id {
            Some(ref sid) => vec![self.message.as_slice(), sid.as_slice()],
            None => vec![self.message.as_slice()],
        }
    }
}

fn decode_point(bytes: &[u8]) -> Option<RistrettoPoint> {
    let mut encoding = <RistrettoPoint as GroupEncoding>::Repr::default();
    if encoding.as_ref().len() != bytes.len() {
        return None;
    }
    encoding.as_mut().copy_from_slice(bytes);
    Option::from(RistrettoPoint::from_bytes(&encoding))
}

/// Derive a ChaCha20 RNG for DH-tuple proof nonces from the party seed and the
/// session transcript (`final_session_id`, participating `pid_list`).
fn dh_tuple_proof_rng(
    seed: &[u8; 32],
    final_session_id: &SessionId,
    pid_list: &[u8],
) -> ChaCha20Rng {
    let nonce_seed: [u8; 32] = Sha256::new()
        .chain(b"SL-VRF-DH-Tuple-Nonce")
        .chain(seed)
        .chain(final_session_id.as_ref())
        .chain(pid_list)
        .finalize()
        .into();
    ChaCha20Rng::from_seed(nonce_seed)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::dkg::VrfKeyshare;

    pub fn init_eval_states(shares: &[VrfKeyshare], message: &[u8]) -> Vec<Context> {
        let mut rng = rand::thread_rng();
        shares
            .iter()
            .map(|ks| {
                Context::new(
                    ks.party_id,
                    ks.threshold,
                    ks.total_parties,
                    message.to_vec(),
                    *ks.shamir_share(),
                    *ks.public_key(),
                    ks.party_public_shares().to_vec(),
                    &mut rng,
                )
                .unwrap()
            })
            .collect()
    }

    pub fn vrf_eval_inner(mut parties: Vec<Context>, threshold: usize) -> Vec<VrfOutput> {
        let msg0: Vec<VrfMsg0> = parties
            .iter_mut()
            .map(|party| party.round0_out().unwrap())
            .collect();
        let msg0_subset: Vec<_> = msg0.into_iter().take(threshold).collect();

        let mut active: Vec<Context> = parties.into_iter().take(threshold).collect();
        let msg1: Vec<VrfMsg1> = active
            .iter_mut()
            .map(|party| party.round0_in(msg0_subset.clone(), None).unwrap())
            .collect();

        active
            .into_iter()
            .map(|party| party.round1_in(msg1.clone()).unwrap())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{init_eval_states, vrf_eval_inner};
    use super::{Context, VrfError};
    use crate::dkg::test_support::{init_states, vrf_dkg_inner};

    fn assert_matching_outputs(outputs: &[super::VrfOutput]) {
        let reference = &outputs[0].output;
        for output in &outputs[1..] {
            assert_eq!(&output.output, reference);
            assert_eq!(output.session_id, outputs[0].session_id);
            assert_eq!(output.pid_list, outputs[0].pid_list);
        }
    }

    #[test]
    fn vrf_eval_3_out_of_3() {
        let shares = vrf_dkg_inner(init_states(3, 3));
        let parties = init_eval_states(&shares, b"vrf-eval-3x3");
        let outputs = vrf_eval_inner(parties, 3);
        assert_eq!(outputs.len(), 3);
        assert_matching_outputs(&outputs);
    }

    #[test]
    fn vrf_eval_2_out_of_3() {
        let shares = vrf_dkg_inner(init_states(3, 2));
        let parties = init_eval_states(&shares, b"vrf-eval-2x3");
        let outputs = vrf_eval_inner(parties, 2);
        assert_eq!(outputs.len(), 2);
        assert_matching_outputs(&outputs);
    }

    #[test]
    fn vrf_eval_same_message_same_output() {
        let shares = vrf_dkg_inner(init_states(3, 2));
        let message = b"deterministic-input";

        let outputs_a = vrf_eval_inner(init_eval_states(&shares, message), 2);
        let outputs_b = vrf_eval_inner(init_eval_states(&shares, message), 2);

        assert_eq!(outputs_a[0].output, outputs_b[0].output);
    }

    #[test]
    fn new_rejects_malformed_keyshare_public_shares_len() {
        let shares = vrf_dkg_inner(init_states(3, 2));
        let ks = &shares[0];
        let mut party_public_shares = ks.party_public_shares().to_vec();
        party_public_shares.pop();

        assert!(matches!(
            Context::new(
                ks.party_id,
                ks.threshold,
                ks.total_parties,
                b"msg".to_vec(),
                *ks.shamir_share(),
                *ks.public_key(),
                party_public_shares,
                &mut rand::thread_rng(),
            ),
            Err(VrfError::InvalidKeyshare)
        ));
    }

    #[test]
    fn new_rejects_malformed_keyshare_party_id() {
        let shares = vrf_dkg_inner(init_states(3, 2));
        let ks = &shares[0];

        assert!(matches!(
            Context::new(
                ks.total_parties,
                ks.threshold,
                ks.total_parties,
                b"msg".to_vec(),
                *ks.shamir_share(),
                *ks.public_key(),
                ks.party_public_shares().to_vec(),
                &mut rand::thread_rng(),
            ),
            Err(VrfError::InvalidKeyshare)
        ));
    }

    #[test]
    fn round0_in_rejects_reentry() {
        use alloc::vec;
        use rand::Rng;

        let shares = vrf_dkg_inner(init_states(3, 2));
        let message = b"no-reentry".to_vec();
        let mut rng = rand::thread_rng();

        let mut victim = Context::new(
            shares[1].party_id,
            shares[1].threshold,
            shares[1].total_parties,
            message.clone(),
            *shares[1].shamir_share(),
            *shares[1].public_key(),
            shares[1].party_public_shares().to_vec(),
            &mut rng,
        )
        .unwrap();
        let mut attacker = Context::new(
            shares[0].party_id,
            shares[0].threshold,
            shares[0].total_parties,
            message,
            *shares[0].shamir_share(),
            *shares[0].public_key(),
            shares[0].party_public_shares().to_vec(),
            &mut rng,
        )
        .unwrap();

        let m0_0 = attacker.round0_out().unwrap();
        let m0_1 = victim.round0_out().unwrap();
        victim
            .round0_in(vec![m0_0.clone(), m0_1.clone()], None)
            .unwrap();

        let mut m0_0b = m0_0;
        m0_0b.session_id = rng.gen();
        assert!(matches!(
            victim.round0_in(vec![m0_0b, m0_1], None),
            Err(VrfError::InvalidState)
        ));
    }

    #[test]
    fn dh_tuple_proof_rng_binds_transcript() {
        let seed = [7u8; 32];
        let sid_a = [1u8; 32];
        let sid_b = [2u8; 32];
        let pids = [0u8, 1u8];

        let mut a = super::dh_tuple_proof_rng(&seed, &sid_a, &pids);
        let mut b = super::dh_tuple_proof_rng(&seed, &sid_b, &pids);
        let mut a2 = super::dh_tuple_proof_rng(&seed, &sid_a, &pids);

        use rand::RngCore;
        let mut out_a = [0u8; 32];
        let mut out_b = [0u8; 32];
        let mut out_a2 = [0u8; 32];
        a.fill_bytes(&mut out_a);
        b.fill_bytes(&mut out_b);
        a2.fill_bytes(&mut out_a2);

        assert_ne!(out_a, out_b);
        assert_eq!(out_a, out_a2);
    }

    /// Run a 2-of-3 evaluation where party `i` uses `purposes[i]`.
    fn eval_with_purposes(
        shares: &[crate::dkg::VrfKeyshare],
        message: &[u8],
        output_bits: usize,
        purposes: [Option<&[u8]>; 2],
    ) -> Result<alloc::vec::Vec<super::VrfOutput>, VrfError> {
        let mut rng = rand::thread_rng();
        let mut parties: alloc::vec::Vec<Context> = shares
            .iter()
            .take(2)
            .zip(purposes)
            .map(|(ks, purpose)| {
                let ctx = Context::new_with_output_bits(
                    ks.party_id,
                    ks.threshold,
                    ks.total_parties,
                    message.to_vec(),
                    output_bits,
                    *ks.shamir_share(),
                    *ks.public_key(),
                    ks.party_public_shares().to_vec(),
                    None,
                    &mut rng,
                )
                .unwrap();
                match purpose {
                    Some(p) => ctx.with_purpose(p.to_vec()).unwrap(),
                    None => ctx,
                }
            })
            .collect();

        let msg0: alloc::vec::Vec<_> = parties
            .iter_mut()
            .map(|p| p.round0_out().unwrap())
            .collect();
        let msg1 = parties
            .iter_mut()
            .map(|p| p.round0_in(msg0.clone(), None))
            .collect::<Result<alloc::vec::Vec<_>, _>>()?;
        parties
            .into_iter()
            .map(|p| p.round1_in(msg1.clone()))
            .collect()
    }

    #[test]
    fn eval_purpose_separates_outputs_and_defaults_are_unchanged() {
        let shares = vrf_dkg_inner(init_states(3, 2));
        let m = b"m/44'/0'/0'";

        let plain = eval_with_purposes(&shares, m, 256, [None, None]).unwrap();
        let again = eval_with_purposes(&shares, m, 256, [None, None]).unwrap();
        assert_eq!(plain[0].output, plain[1].output);
        assert_eq!(
            plain[0].output, again[0].output,
            "default output is deterministic"
        );

        let a = eval_with_purposes(&shares, m, 256, [Some(b"A"), Some(b"A")]).unwrap();
        let b = eval_with_purposes(&shares, m, 256, [Some(b"B"), Some(b"B")]).unwrap();
        assert_eq!(a[0].output, a[1].output);
        assert_ne!(a[0].output, plain[0].output);
        assert_ne!(a[0].output, b[0].output);

        // The requested length is bound too: a shorter output is not a prefix of a longer one.
        let a128 = eval_with_purposes(&shares, m, 128, [Some(b"A"), Some(b"A")]).unwrap();
        assert_ne!(a128[0].output[..], a[0].output[..16]);
    }

    #[test]
    fn eval_rejects_mixed_purposes() {
        let shares = vrf_dkg_inner(init_states(3, 2));
        let m = b"path";
        for purposes in [[Some(&b"A"[..]), None], [Some(b"A"), Some(b"B")]] {
            let err = eval_with_purposes(&shares, m, 256, purposes).err();
            assert!(
                matches!(err, Some(VrfError::ConsistencyHashMismatch(_))),
                "{err:?}"
            );
        }
    }

    #[test]
    fn eval_purpose_must_be_set_before_round0_and_non_empty() {
        let shares = vrf_dkg_inner(init_states(3, 2));
        let mut ctx = init_eval_states(&shares, b"m").remove(0);
        ctx.round0_out().unwrap();
        assert_eq!(
            ctx.with_purpose(b"A".to_vec()).err(),
            Some(VrfError::InvalidState)
        );

        let ctx = init_eval_states(&shares, b"m").remove(0);
        assert_eq!(
            ctx.with_purpose(alloc::vec::Vec::new()).err(),
            Some(VrfError::InvalidState)
        );
    }
}
