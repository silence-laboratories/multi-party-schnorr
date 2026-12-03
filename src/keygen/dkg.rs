// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crypto_bigint::subtle::ConstantTimeEq;
use crypto_box::{PublicKey, SecretKey};
use elliptic_curve::{group::GroupEncoding, Group};
use ff::{Field, PrimeField};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{digest::Update, Digest, Sha256};
use zeroize::Zeroizing;

use sl_mpc_mate::math::GroupPolynomial;

use crate::common::{
    ser::Serializable,
    traits::{GroupElem, InitRound, Round, RoundSize, ScalarReduce, ValidPoint},
    utils::{
        calculate_final_session_id_with_commitments, decrypt_message, encrypt_message, BaseMessage,
        EncryptedData, HashBytes, SessionId,
    },
    DLogProof,
};

#[cfg(feature = "vrf")]
use crate::common::compute_additive_public_shares;

use super::{
    types::{KeyEntropy, KeygenError, KeygenParams},
    KeyRefreshData, KeygenMsg1, KeygenMsg2, Keyshare,
};

/// LABEL for the keygen protocol
pub const DKG_LABEL: &[u8] = b"SilenceLaboratories-Schnorr-DKG";

/// Keygen party
/// The keygen party is a state machine that implements the keygen protocol.
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(bound(
        serialize = "T: serde::Serialize",
        deserialize = "T: serde::Deserialize<'de>"
    ))
)]
pub struct KeygenParty<T, G>
where
    G: Group + GroupEncoding + ValidPoint,
    G::Scalar: Serializable,
{
    params: KeygenParams,
    rand_params: KeyEntropy<G>,
    seed: [u8; 32],
    state: T,
    key_refresh_data: Option<KeyRefreshData<G>>,
}

impl<T, G> RoundSize for KeygenParty<T, G>
where
    G: Group + GroupEncoding + ValidPoint,
    G::Scalar: Serializable,
{
    fn message_count(&self) -> usize {
        self.params.n as usize
    }
}

#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(bound(
        serialize = "R: serde::Serialize",
        deserialize = "R: serde::Deserialize<'de>"
    ))
)]
pub struct Session<R>
where
    R: Round,
    R::InputMessage: Serializable,
{
    state: R,
    messages: Vec<R::InputMessage>,
}

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct R0;

/// State of a keygen party after receiving public keys of all parties and generating the first message.
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(bound(
        serialize = "G: Group + GroupEncoding + ValidPoint",
        deserialize = "G: Group + GroupEncoding + ValidPoint"
    ))
)]
pub struct R1<G>
where
    G: Group + GroupEncoding + ValidPoint,
{
    big_a_i: GroupPolynomial<G>,
    c_i_j: Vec<EncryptedData>,
    commitment: HashBytes,
}

/// State of a keygen party after processing the first message.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct R2 {
    final_session_id: SessionId,
    commitment_list: Vec<HashBytes>,
    sid_i_list: Vec<SessionId>,
}

fn validate_input(
    t: u8,
    n: u8,
    party_id: u8,
    my_enc_key: &PublicKey,
    party_enc_keys: &[(u8, PublicKey)],
) -> Result<(), KeygenError> {
    if party_id >= n {
        return Err(KeygenError::InvalidPid);
    }

    if t > n || t < 2 {
        return Err(KeygenError::InvalidT);
    }

    if party_enc_keys.len() != n as usize {
        return Err(KeygenError::InvalidParticipantSet);
    }

    // Check if all the keys are present
    for pid in 0..n {
        let Some(enc_key) = find_enc_key(pid, party_enc_keys) else {
            return Err(KeygenError::InvalidParticipantSet);
        };

        if pid == party_id && enc_key != my_enc_key {
            return Err(KeygenError::InvalidParticipantSet);
        }
    }

    Ok(())
}

impl<G> KeygenParty<R0, G>
where
    G: GroupElem,
    G::Scalar: ScalarReduce<[u8; 32]>,
    G::Scalar: Serializable,
{
    /// Create a new keygen party.
    ///
    /// # Seed
    ///
    /// `seed` is the only source of randomness for this party: the polynomial, session id,
    /// blinding value, chain-code contribution and `crypto_box` nonces are all derived from it with
    /// `ChaCha20Rng`. It must be 32 bytes from a cryptographically secure RNG, fresh for every run,
    /// kept secret and never reused: the same seed reproduces the same polynomial and the same
    /// nonces under the same static keys.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        t: u8,
        n: u8,
        party_id: u8,
        decryption_key: Arc<SecretKey>,
        encyption_keys: Vec<(u8, PublicKey)>,
        refresh_data: Option<KeyRefreshData<G>>,
        key_id: Option<[u8; 32]>,
        seed: [u8; 32],
        extra_data: Option<Vec<u8>>,
    ) -> Result<Self, KeygenError> {
        let mut rng = ChaCha20Rng::from_seed(seed);
        let mut rand_params = KeyEntropy::generate(t, &mut rng);

        // Set the constant polynomial to the keyshare secret.
        // s_i_0 is the current party's additive share of the private key
        if let Some(ref v) = refresh_data {
            rand_params.polynomial.set_constant(v.s_i_0);
            rand_params.chain_code_id = v.root_chain_code;
        }

        Self::new_with_context(
            t,
            n,
            party_id,
            decryption_key,
            encyption_keys,
            rand_params,
            refresh_data,
            key_id,
            rng.gen(),
            extra_data,
        )
    }

    /// Create a new keygen protocol instance with a given context. Used for testing purposes internally.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_context(
        t: u8,
        n: u8,
        party_id: u8,
        dec_key: Arc<crypto_box::SecretKey>,
        party_enc_keys: Vec<(u8, PublicKey)>,
        rand_params: KeyEntropy<G>,
        key_refresh_data: Option<KeyRefreshData<G>>,
        key_id: Option<[u8; 32]>,
        seed: [u8; 32],
        extra_data: Option<Vec<u8>>,
    ) -> Result<Self, KeygenError> {
        validate_input(t, n, party_id, &dec_key.public_key(), &party_enc_keys)?;

        // Validate refresh data
        if let Some(ref v) = key_refresh_data {
            let is_lost = v.lost_keyshare_party_ids.contains(&party_id);
            let cond1 = v.expected_public_key == G::identity();
            let cond2 = v.lost_keyshare_party_ids.len() > (n - t).into();
            let cond3 = rand_params.polynomial.get_constant() != &v.s_i_0;
            let cond4 = if is_lost {
                v.s_i_0 != G::Scalar::ZERO
            } else {
                v.s_i_0 == G::Scalar::ZERO
            };
            if cond1 || cond2 || cond3 || cond4 {
                return Err(KeygenError::InvalidRefresh);
            }
        }

        Ok(Self {
            params: KeygenParams {
                t,
                n,
                party_id,
                dec_key,
                party_enc_keys,
                key_id,
                extra_data,
                orchard_ak_sign_normalize: false,
            },
            rand_params,
            seed,
            key_refresh_data,
            state: R0,
        })
    }

    /// Enable Orchard ak sign normalization after DKG (RedPallas only).
    ///
    /// When enabled, if the compressed public key has ỹ = 1 (high bit of the last
    /// encoding byte), every party sets `d_i := -d_i` and `pk := -pk` so that
    /// `sum{-shares} = -pk` and the resulting ak satisfies Orchard's ỹ = 0 check.
    ///
    /// All parties must call this (or none). No-op for non-RedPallas groups at
    /// the DKG finish step. Builder-style: consumes `self` and returns `Self`.
    pub fn with_orchard_ak_sign_normalize(mut self) -> Self {
        self.params.orchard_ak_sign_normalize = true;
        self
    }

    pub fn encryption_key(&self) -> crypto_box::PublicKey {
        self.params.dec_key.public_key()
    }

    pub fn into_session(self) -> Result<Session<KeygenParty<R1<G>, G>>, KeygenError> {
        Session::init(self)
    }
}

// Protocol 12 from https://eprint.iacr.org/2022/374.pdf
// Simple Three-Round Multiparty Schnorr Signing with Full Simulatability
impl<G> Round for KeygenParty<R0, G>
where
    G: GroupElem,
    G::Scalar: Serializable,
{
    type InputMessage = ();
    type Input = ();
    type Error = KeygenError;
    type Output = (KeygenParty<R1<G>, G>, KeygenMsg1);

    /// Protocol 21, step 2. From https://eprint.iacr.org/2022/374.pdf.
    fn process(self, _: ()) -> Result<Self::Output, Self::Error> {
        // 12.2(a) Sampling random session-id was done in KeyEntropy.

        // 12.2(b) Sampling random polynomial was done in KeyEntropy.
        let big_a_i = self.rand_params.polynomial.commit();

        // 12.2(c)
        let mut rng = ChaCha20Rng::from_seed(self.seed);
        let c_i_j = (0..self.params.n)
            .map(|party_id| {
                // party_id is also the index of the party's data in all the lists.
                let ek_i = find_enc_key(party_id, &self.params.party_enc_keys)
                    .ok_or(KeygenError::InvalidPid)?;

                // Party's point is just party-id. (Adding 1 because party-id's start from 0).
                let d_i = self
                    .rand_params
                    .polynomial
                    .evaluate_at(&G::Scalar::from((party_id + 1) as u64));

                let mut plaintext = [0u8; 64];
                plaintext[..32].copy_from_slice(d_i.to_repr().as_ref());
                plaintext[32..].copy_from_slice(&self.rand_params.chain_code_id);

                let enc_data = encrypt_message(
                    (&self.params.dec_key, self.params.party_id),
                    (ek_i, party_id),
                    &plaintext,
                    &mut rng,
                )
                .ok_or(KeygenError::EncryptionError)?;

                Ok(enc_data)
            })
            .collect::<Result<Vec<_>, KeygenError>>()?;

        // 12.2(d)
        let commitment = hash_commitment(
            &self.rand_params.session_id,
            self.params.party_id,
            &big_a_i,
            &c_i_j,
            &self.rand_params.r_i,
            &self.rand_params.chain_code_id,
        );

        // 12.2(f)
        let msg1 = KeygenMsg1 {
            from_party: self.params.party_id,
            session_id: self.rand_params.session_id,
            commitment,
        };

        let next_state = KeygenParty {
            params: self.params,
            rand_params: self.rand_params,
            key_refresh_data: self.key_refresh_data,
            state: R1 {
                big_a_i,
                commitment,
                c_i_j,
            },
            seed: rng.gen(),
        };

        Ok((next_state, msg1))
    }
}

impl<G> InitRound for KeygenParty<R0, G>
where
    G: GroupElem,
    G::Scalar: ScalarReduce<[u8; 32]>,
    G::Scalar: Serializable,
{
    type OutputMessage = KeygenMsg1;

    type Next = KeygenParty<R1<G>, G>;

    type Error = KeygenError;

    fn init(self) -> Result<(Self::Next, Self::OutputMessage), Self::Error> {
        Self::process(self, ())
    }
}

impl<G> Round for KeygenParty<R1<G>, G>
where
    G: GroupElem,
    G::Scalar: ScalarReduce<[u8; 32]>,
    G::Scalar: Serializable,
{
    type InputMessage = KeygenMsg1;
    type Input = Vec<KeygenMsg1>;
    type Error = KeygenError;
    type Output = (KeygenParty<R2, G>, KeygenMsg2<G>);

    fn process(self, messages: Self::Input) -> Result<Self::Output, Self::Error> {
        let n = self.params.n as usize;
        let messages = validate_input_messages(messages, self.params.n)?;
        let mut sid_i_list = Vec::with_capacity(n);
        let mut commitment_list = Vec::with_capacity(n);
        let mut party_id_list = Vec::with_capacity(n);

        // 12.4(a)
        for message in &messages {
            if message.party_id() == self.params.party_id {
                let cond1 = self.rand_params.session_id == message.session_id;
                let cond2 = self.state.commitment == message.commitment;
                if !(cond1 && cond2) {
                    return Err(KeygenError::Abort("Invalid message in list"));
                }
            }
            let party_pubkey_idx = message.party_id();

            sid_i_list.push(message.session_id);
            commitment_list.push(message.commitment);
            party_id_list.push(party_pubkey_idx);
        }

        let final_sid = calculate_final_session_id_with_commitments(
            party_id_list.iter().copied(),
            &sid_i_list,
            &commitment_list,
            &[],
        );

        // 12.4(b)
        // Bind DLog nonces to the transcript: if the same R1 state is processed
        // twice with a different set of KeygenMsg1 (different final_sid), every
        // nonce differs; with the same final_sid the proofs are byte-identical.
        let nonce_seed: [u8; 32] = Sha256::new()
            .chain(b"SL-Keygen-DLog-Nonce")
            .chain(self.seed)
            .chain(final_sid.as_ref())
            .finalize()
            .into();
        let mut rng = ChaCha20Rng::from_seed(nonce_seed);
        let dlog_sid = Sha256::new()
            .chain(b"SL-EDDSA-DLOG-PROOF")
            .chain(final_sid.as_ref())
            .chain((self.params.party_id as u32).to_be_bytes())
            .chain(b"DLOG-PROOF-1-SID")
            .finalize()
            .into();

        let dlog_proofs = self
            .rand_params
            .polynomial
            .iter()
            .map(|f_i| DLogProof::<G>::prove(&dlog_sid, f_i, &mut rng))
            .collect::<Vec<_>>();

        // 12.4(d)
        let msg2 = KeygenMsg2 {
            from_party: self.params.party_id,
            session_id: final_sid,
            big_a_i_poly: self.state.big_a_i.coeffs,
            c_i_list: self.state.c_i_j,
            r_i: self.rand_params.r_i,
            dlog_proofs_i: dlog_proofs,
        };

        let next_state = KeygenParty {
            params: self.params,
            state: R2 {
                final_session_id: final_sid,
                commitment_list,
                sid_i_list,
            },
            key_refresh_data: self.key_refresh_data,
            rand_params: self.rand_params,
            seed: rng.gen(),
        };

        Ok((next_state, msg2))
    }
}

impl<G> Round for KeygenParty<R2, G>
where
    G: GroupElem,
    G::Scalar: ScalarReduce<[u8; 32]>,
    G::Scalar: Serializable,
{
    type InputMessage = KeygenMsg2<G>;
    type Input = Vec<KeygenMsg2<G>>;
    type Error = KeygenError;
    type Output = Keyshare<G>;

    fn process(self, messages: Self::Input) -> Result<Self::Output, Self::Error> {
        let messages = validate_input_messages(messages, self.params.n)?;

        // Per sender: verify the message and decrypt the ciphertext addressed
        // to this party. The plaintext is needed here because the sender's
        // round-1 commitment also binds the chain-code contribution inside it.
        let plaintexts = messages
            .iter()
            .map(|msg| {
                if msg.session_id != self.state.final_session_id {
                    return Err(KeygenError::InvalidParticipantSet);
                }

                // Peer-supplied ciphertext list: exactly one entry per party, and
                // every entry addressed from `msg.from_party` to its list index.
                // Checked before any indexing so a malformed message is an error,
                // not a panic.
                if msg.c_i_list.len() != self.params.n as usize {
                    return Err(KeygenError::InvalidMsgCount);
                }
                let well_addressed = msg.c_i_list.iter().enumerate().all(|(idx, c)| {
                    c.sender_pid == msg.from_party && c.receiver_pid as usize == idx
                });
                if !well_addressed {
                    return Err(KeygenError::InvalidParticipantSet);
                }

                // Reject commitment points outside the prime-order subgroup
                // (e.g. Ed25519 torsion), AUDIT-006.
                if msg.big_a_i_poly.iter().any(|p| !p.is_valid_public_point()) {
                    return Err(KeygenError::ProofError);
                }

                let party_id = msg.party_id();

                let encrypted_d_i = &msg.c_i_list[self.params.party_id as usize];
                let sender_pubkey = find_enc_key(party_id, &self.params.party_enc_keys)
                    .ok_or(KeygenError::InvalidPid)?;
                let plaintext = Zeroizing::new(
                    decrypt_message(&self.params.dec_key, sender_pubkey, encrypted_d_i)
                        .ok_or(KeygenError::DecryptionError)?,
                );
                let chain_code_id: [u8; 32] = plaintext[32..].try_into().unwrap();

                // 12.6(b)-i Verify commitments.
                let sid = &self.state.sid_i_list[party_id as usize];
                let commitment = &self.state.commitment_list[party_id as usize];
                let commit_hash = hash_commitment(
                    sid,
                    party_id,
                    &msg.big_a_i_poly,
                    &msg.c_i_list,
                    &msg.r_i,
                    &chain_code_id,
                );
                let commit_cond = bool::from(commit_hash.ct_eq(commitment));

                // 12.6(b)-ii Verify DLog proofs
                // Verify DLog proofs.
                let dlog_sid = Sha256::new()
                    .chain(b"SL-EDDSA-DLOG-PROOF")
                    .chain(self.state.final_session_id.as_ref())
                    .chain((party_id as u32).to_be_bytes())
                    .chain(b"DLOG-PROOF-1-SID")
                    .finalize()
                    .into();

                let dlog_cond = verfiy_dlog_proofs(
                    &msg.dlog_proofs_i,
                    &msg.big_a_i_poly,
                    &dlog_sid,
                    self.params.t,
                );

                if !(dlog_cond && commit_cond) {
                    return Err(KeygenError::ProofError);
                }

                Ok::<_, KeygenError>(plaintext)
            })
            .collect::<Result<Vec<_>, KeygenError>>()?;

        let mut d_i_vals = Vec::with_capacity(messages.len());

        let mut chain_code_sids: Vec<[u8; 32]> = Vec::with_capacity(messages.len());

        // 12.6(c)
        for (party_id, plaintext) in plaintexts.iter().enumerate() {
            let party_id = party_id as u8;

            // Decode the scalar from the bytes.
            let mut encoding = <G::Scalar as PrimeField>::Repr::default();
            encoding.as_mut().copy_from_slice(&plaintext[..32]);

            let d_i = G::Scalar::from_repr(encoding)
                .into_option()
                .ok_or(KeygenError::InvalidDiPlaintext)?;

            d_i_vals.push(d_i);

            let chain_code_sid = plaintext[32..].try_into().unwrap();

            let is_lost = self
                .key_refresh_data
                .as_ref()
                .map(|r| r.lost_party_ids().contains(&party_id))
                .unwrap_or(false);

            if !is_lost {
                chain_code_sids.push(chain_code_sid);
            }
        }

        let d_i_share: G::Scalar = d_i_vals.iter().sum();

        let root_chain_code: [u8; 32] = if self.key_refresh_data.is_some() {
            let root_chain_code = chain_code_sids[0];

            if !chain_code_sids.iter().all(|&item| item == root_chain_code) {
                return Err(KeygenError::InvalidRefresh);
            }

            root_chain_code
        } else {
            chain_code_sids
                .into_iter()
                .fold(
                    Sha256::new().chain_update(b"SL-Keygen-ChainCode"),
                    |hasher, sid| hasher.chain_update(sid),
                )
                .finalize()
                .into()
        };

        let empty_poly = (0..self.params.t).map(|_| G::identity()).collect();
        let mut big_a_poly = GroupPolynomial::new(empty_poly);

        // Validate polynomial constant terms
        for msg in messages {
            let mut is_lost = false;
            if let Some(ref data) = self.key_refresh_data {
                is_lost = data.lost_keyshare_party_ids.contains(&msg.party_id());
            }
            let is_identity = msg.big_a_i_poly[0] == G::identity();

            if (is_lost && !is_identity) || (!is_lost && is_identity) {
                return Err(KeygenError::InvalidRefresh);
            }

            // 12.6(d)
            big_a_poly.add_mut(&msg.big_a_i_poly);

            // 12.6(e)
            let d_i = d_i_vals[msg.party_id() as usize];
            // let expected_point = EdwardsPoint::mul_base(&d_i);
            let expected_point = G::generator() * d_i;

            let calc_point = GroupPolynomial::new(msg.big_a_i_poly)
                .evaluate_at(&G::Scalar::from((self.params.party_id + 1) as u64));

            if !bool::from(expected_point.ct_eq(&calc_point)) {
                return Err(KeygenError::Abort(
                    "invalid d_i share/ given group polynomial",
                ));
            }
        }

        let public_key = big_a_poly.get_constant();

        // Public key before the sign normalizations below, to detect a negation (AUDIT-019).
        #[cfg(feature = "vrf")]
        let public_key_before_normalize = public_key;

        #[cfg(feature = "vrf")]
        let party_public_shares = compute_additive_public_shares(&big_a_poly, self.params.n);

        // 12.6(e)
        let expected_point: G = G::generator() * d_i_share;
        let calc_point =
            big_a_poly.evaluate_at(&G::Scalar::from((self.params.party_id + 1) as u64));

        if !bool::from(expected_point.ct_eq(&calc_point)) {
            return Err(KeygenError::Abort(
                "invalid d_i share/ given group polynomial",
            ));
        }

        // Check if refresh is valid
        if let Some(data) = self.key_refresh_data {
            if public_key != data.expected_public_key {
                return Err(KeygenError::InvalidRefresh);
            }
        }

        #[cfg(feature = "taproot")]
        let (public_key, d_i_share) = {
            use core::ops::Neg;
            use elliptic_curve::point::AffineCoordinates;

            if (&public_key as &dyn core::any::Any)
                .downcast_ref::<k256::ProjectivePoint>()
                .is_some_and(|taproot_pubkey| bool::from(taproot_pubkey.to_affine().y_is_odd()))
            {
                // For Taproot (k256::ProjectivePoint), ensure the internal key has even Y per BIP-340.
                // If Y is odd, negate both the public key and this party's secret share.
                (public_key.neg(), d_i_share.neg())
            } else {
                // For non-Taproot groups, or when Y is already even, return values unchanged.
                (public_key, d_i_share)
            }
        };

        // Orchard ak sign normalization (Zcash Protocol Spec §4.2.3): when enabled via
        // KeygenParty::with_orchard_ak_sign_normalize(), ensure ỹ = 0 on the group public
        // key. If the high bit of repr(pk) is 1, all parties negate their share and the
        // public key so sum{-d_i} = -pk.
        #[cfg(feature = "redpallas")]
        let (public_key, d_i_share) = {
            use core::ops::Neg;

            use crate::common::redpallas::RedPallasPoint;

            if self.params.orchard_ak_sign_normalize {
                if let Some(pk) =
                    (&public_key as &dyn core::any::Any).downcast_ref::<RedPallasPoint>()
                {
                    if pk.y_coord_sign_bit_set() {
                        (public_key.neg(), d_i_share.neg())
                    } else {
                        (public_key, d_i_share)
                    }
                } else {
                    (public_key, d_i_share)
                }
            } else {
                (public_key, d_i_share)
            }
        };

        // The normalizations above negate the public key and every party's share, so the
        // additive public shares K_j = λ_j·d_j·G must be negated with them (AUDIT-019).
        #[cfg(feature = "vrf")]
        let party_public_shares: Vec<G> = if public_key != public_key_before_normalize {
            party_public_shares.into_iter().map(|k| -k).collect()
        } else {
            party_public_shares
        };

        // Invariant of the stored keyshare: the public shares add up to the public key and
        // the local one matches this party's secret share.
        #[cfg(feature = "vrf")]
        {
            let sum = party_public_shares
                .iter()
                .fold(G::identity(), |acc, k| acc + k);
            let coeff =
                crate::common::get_lagrange_coeff::<G>(&self.params.party_id, 0..self.params.n);
            let local = G::generator() * (d_i_share * coeff);
            let stored = party_public_shares.get(self.params.party_id as usize);
            if sum != public_key || stored != Some(&local) {
                return Err(KeygenError::Abort("inconsistent party public shares"));
            }
        }

        let key_id = self
            .params
            .key_id
            .unwrap_or_else(|| sha2::Sha256::digest(public_key.to_bytes()).into());

        let keyshare = Keyshare {
            threshold: self.params.t,
            total_parties: self.params.n,
            party_id: self.params.party_id,
            key_id,
            d_i: d_i_share,
            public_key,
            #[cfg(feature = "vrf")]
            party_public_shares,
            extra_data: self.params.extra_data,
            root_chain_code,
            #[cfg(feature = "keyshare-session-id")]
            final_session_id: self.state.final_session_id,
        };
        Ok(keyshare)
    }
}

/// Round-1 commitment of a party.
///
/// `chain_code_id` is the chain-code contribution the sender placed inside
/// every per-recipient ciphertext. Binding it here makes a sender that
/// encrypts different contributions to different recipients fail the check of
/// at least one honest party, so all parties derive the same `root_chain_code`.
fn hash_commitment<G: GroupElem>(
    session_id: &SessionId,
    party_id: u8,
    big_f_i_vec: &[G],
    ciphertexts: &[EncryptedData],
    r_i: &[u8; 32],
    chain_code_id: &[u8; 32],
) -> HashBytes {
    let mut hasher = Sha256::new()
        .chain_update(b"SL-Keygen-Commitment")
        .chain_update(session_id.as_ref())
        .chain_update(party_id.to_be_bytes());
    for point in big_f_i_vec.iter() {
        sha2::Digest::update(&mut hasher, point.to_bytes());
    }
    for c in ciphertexts {
        sha2::Digest::update(&mut hasher, bytemuck::bytes_of(c));
    }
    sha2::Digest::update(&mut hasher, r_i);
    sha2::Digest::update(&mut hasher, chain_code_id);
    hasher.finalize().into()
}

// makes sure a party receives the correct number of message, sorts by
// party-id.
fn validate_input_messages<M: BaseMessage>(
    mut messages: Vec<M>,
    n: u8,
) -> Result<Vec<M>, KeygenError> {
    if messages.len() != n as usize {
        return Err(KeygenError::InvalidMsgCount);
    }

    messages.sort_by_key(|msg| msg.party_id());

    messages
        .iter()
        .enumerate()
        .all(|(pid, msg)| msg.party_id() as usize == pid)
        .then_some(messages)
        .ok_or(KeygenError::InvalidParticipantSet)
}

fn verfiy_dlog_proofs<G: GroupElem>(
    proofs: &[DLogProof<G>],
    points: &[G],
    dlog_sid: &SessionId,
    threshold: u8,
) -> bool
where
    G::Scalar: ScalarReduce<[u8; 32]>,
{
    let mut valid = true;
    if proofs.len() != points.len() || proofs.len() != threshold as usize {
        valid = false;
    }

    for (proof, point) in proofs.iter().zip(points) {
        if !proof.verify(dlog_sid, point) {
            valid = false;
        }
    }

    valid
}

fn find_enc_key(pid: u8, party_enc_keys: &[(u8, PublicKey)]) -> Option<&PublicKey> {
    party_enc_keys
        .iter()
        .find(|(id, _)| id == &pid)
        .map(|(_, key)| key)
}

impl<R, M> Session<R>
where
    M: Serializable,
    R: Round<Input = Vec<M>, InputMessage = M>,
    R: RoundSize,
    M: Clone,
{
    /// Create initial session.
    pub fn init<I>(state: I) -> Result<Self, I::Error>
    where
        I: InitRound<Next = R, OutputMessage = R::InputMessage>,
    {
        let (state, msg) = state.init()?;
        let mut messages = Vec::with_capacity(state.message_count());
        messages.push(msg);

        Ok(Self { state, messages })
    }

    /// Create second round session using values retuned by method
    /// `handle_messages()`.
    pub fn next(state: R, prev: M) -> Self {
        let mut messages = Vec::with_capacity(state.message_count());
        messages.push(prev);

        Self { state, messages }
    }

    /// Call a passed clozure with a reference to a broadcast message.
    pub fn with_first_message<O, F>(&self, f: F) -> O
    where
        F: FnOnce(&R::InputMessage) -> O,
    {
        f(&self.messages[0])
    }

    /// Make a clone of broadcast message created by the session.
    /// It uses method `with_first_message()` to clone the message.
    pub fn output_message(&self) -> R::InputMessage {
        self.with_first_message(|m| m.clone())
    }

    /// Receive a broadcast message. Returns `true` if all messages
    /// received and session ready to call method
    /// `process_messages()`.
    pub fn recv_message(&mut self, msg: M) -> bool {
        self.messages.push(msg);
        self.messages.len() == self.state.message_count()
    }

    /// Process message collected by `recv_message()` and return next
    /// state and message or key share.
    pub fn process_messages(self) -> Result<R::Output, R::Error> {
        self.state.process(self.messages)
    }
}

#[cfg(any(feature = "eddsa", feature = "taproot"))]
#[cfg(test)]
mod test {
    use super::*;

    use crate::{common::utils::support::run_keygen, keygen::utils::setup_keygen};

    fn run_dkg_session<const T: usize, const N: usize, G: GroupElem>()
    where
        G::Scalar: ScalarReduce<[u8; 32]>,
        G::Scalar: Serializable,
    {
        let mut first_round = setup_keygen::<G>(T as u8, N as u8)
            .map(Session::init)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        // collect first broadcast message from all sessions
        let msgs = first_round
            .iter()
            .map(|s| s.output_message())
            .collect::<Vec<_>>();

        // broadcast the first message to a appropriate sessions
        for (p, msg) in msgs.into_iter().enumerate() {
            first_round
                .iter_mut()
                .enumerate()
                .filter(|&(other, _)| other != p)
                .for_each(|(_, s)| {
                    s.recv_message(msg.clone());
                });
        }

        // Handle the first round, create new session/state and
        // collect second broadcast message from the new sessions.
        let (mut second_round, msgs): (Vec<_>, Vec<_>) = first_round
            .into_iter()
            .map(|s| {
                let (state, msg) = s.process_messages().unwrap();
                let state = Session::next(state, msg.clone());

                (state, msg)
            })
            .unzip();

        // broadcast the second message to a appropriate sessions
        for (p, msg) in msgs.into_iter().enumerate() {
            second_round
                .iter_mut()
                .enumerate()
                .filter(|&(other, _)| other != p)
                .for_each(|(_, s)| {
                    s.recv_message(msg.clone());
                });
        }

        // Process messages of the second round and output key shares.
        let _shares = second_round
            .into_iter()
            .map(|s| s.process_messages().unwrap())
            .collect::<Vec<_>>();
    }

    #[cfg(feature = "eddsa")]
    #[test]
    fn keygen_curve25519() {
        use curve25519_dalek::EdwardsPoint;

        run_keygen::<2, 2, EdwardsPoint>();
        run_keygen::<2, 3, EdwardsPoint>();
        run_keygen::<3, 5, EdwardsPoint>();
        run_keygen::<5, 5, EdwardsPoint>();
        run_keygen::<5, 10, EdwardsPoint>();
        run_keygen::<10, 10, EdwardsPoint>();
        run_keygen::<9, 20, EdwardsPoint>();
    }
    #[cfg(feature = "redpallas")]
    #[test]
    fn keygen_redpallas() {
        use crate::common::redpallas::RedPallasPoint;

        run_keygen::<2, 2, RedPallasPoint>();
        run_keygen::<2, 3, RedPallasPoint>();
        run_keygen::<3, 5, RedPallasPoint>();
        run_keygen::<5, 5, RedPallasPoint>();
        run_keygen::<5, 10, RedPallasPoint>();
        run_keygen::<10, 10, RedPallasPoint>();
        run_keygen::<9, 20, RedPallasPoint>();
    }
    #[cfg(feature = "redpallas")]
    #[test]
    fn keygen_redpallas_session() {
        use crate::common::redpallas::RedPallasPoint;

        run_dkg_session::<2, 2, RedPallasPoint>();
        run_dkg_session::<2, 3, RedPallasPoint>();
        run_dkg_session::<3, 5, RedPallasPoint>();
        run_dkg_session::<5, 5, RedPallasPoint>();
        run_dkg_session::<5, 10, RedPallasPoint>();
        run_dkg_session::<10, 10, RedPallasPoint>();
        run_dkg_session::<9, 20, RedPallasPoint>();
    }

    /// Orchard ak sign normalization: with `with_orchard_ak_sign_normalize()`,
    /// every party's resulting public key must have ỹ = 0 (high bit of last encoding byte cleared),
    /// and all parties must agree on the same (possibly negated) public key / share relation.
    /// Then a threshold RedDSA signature over those shares must verify against that public key.
    #[cfg(feature = "redpallas")]
    #[test]
    fn keygen_redpallas_orchard_ak_sign_normalize() {
        use core::ops::Neg;
        use std::sync::Arc;

        use crate::common::redpallas::RedPallasPoint;
        use crate::common::utils::support::run_round;
        use crate::keygen::utils::generate_pki;
        use crate::sign::{SignerParty, R0};
        use elliptic_curve::Group;
        use group::GroupEncoding;
        use rand::{Rng, SeedableRng};
        use reddsa::orchard::SpendAuth;
        use reddsa::{Signature, VerificationKey};

        let t = 2u8;
        let n = 3u8;
        let mut rng = rand::rngs::StdRng::seed_from_u64(0);
        let (party_key_list, party_pubkey_list) = generate_pki(n.into(), &mut rng);

        let parties: Vec<_> = (0..n)
            .map(|idx| {
                KeygenParty::new(
                    t,
                    n,
                    idx,
                    party_key_list[idx as usize].clone(),
                    party_pubkey_list.clone(),
                    None,
                    None,
                    rng.gen(),
                    None,
                )
                .unwrap()
                .with_orchard_ak_sign_normalize()
            })
            .collect();

        let (actors, msgs): (Vec<_>, Vec<_>) = run_round(parties, ()).into_iter().unzip();
        let (actors, msgs): (Vec<_>, Vec<_>) = run_round(actors, msgs).into_iter().unzip();
        let shares: Vec<Keyshare<RedPallasPoint>> = run_round(actors, msgs);

        let pk0 = shares[0].public_key;
        assert!(
            !pk0.y_coord_sign_bit_set(),
            "Orchard ak must have ỹ = 0 after normalization"
        );
        let bytes = pk0.to_bytes();
        assert_eq!(bytes.as_ref()[31] & 0x80, 0);

        for share in &shares {
            assert_eq!(share.public_key, pk0);
            let flipped = share.public_key.neg();
            assert!(
                flipped.y_coord_sign_bit_set() || pk0 == RedPallasPoint::identity(),
                "negating a ỹ=0 point must yield ỹ=1 (except identity)"
            );
        }

        // Threshold sign with a 2-of-3 quorum; path "m" keeps soft-derive offset at zero
        // so the session starts from the normalized DKG public key.
        let msg = b"orchard ak sign-normalize verify";
        let path: derivation_path::DerivationPath = "m".parse().unwrap();
        let subset: Vec<_> = shares.into_iter().take(2).collect();
        let sign_parties: Vec<SignerParty<R0, RedPallasPoint>> = subset
            .into_iter()
            .map(Arc::new)
            .map(|keyshare| {
                SignerParty::<_, RedPallasPoint>::new(
                    keyshare,
                    msg.to_vec(),
                    path.clone(),
                    &mut rng,
                )
            })
            .collect();

        let (parties, msgs): (Vec<_>, Vec<_>) = run_round(sign_parties, ()).into_iter().unzip();
        let (parties, msgs): (Vec<_>, Vec<_>) = run_round(parties, msgs).into_iter().unzip();
        let ready_parties: Vec<_> = run_round(parties, msgs);

        assert_eq!(ready_parties[0].public_key, pk0);
        assert_eq!(ready_parties[1].public_key, pk0);

        let vk_bytes: [u8; 32] = ready_parties[0]
            .public_key
            .to_bytes()
            .as_ref()
            .try_into()
            .unwrap();

        let (parties, partial_sigs): (Vec<_>, Vec<_>) =
            run_round(ready_parties, ()).into_iter().unzip();
        let (signatures, _): (Vec<_>, Vec<_>) =
            run_round(parties, partial_sigs).into_iter().unzip();

        let sig_bytes: [u8; 64] = signatures[0];
        let vk = VerificationKey::<SpendAuth>::try_from(vk_bytes).expect("valid SpendAuth vk");
        let sig = Signature::<SpendAuth>::from(sig_bytes);
        vk.verify(msg, &sig)
            .expect("signature must verify against normalized DKG public key");
    }

    #[cfg(feature = "taproot")]
    #[test]
    fn keygen_taproot() {
        use k256::ProjectivePoint;

        run_keygen::<2, 2, ProjectivePoint>();
        run_keygen::<2, 3, ProjectivePoint>();
        run_keygen::<3, 5, ProjectivePoint>();
        run_keygen::<5, 10, ProjectivePoint>();
        run_keygen::<9, 20, ProjectivePoint>();
    }

    /// AUDIT-019: the Taproot even-Y normalization must negate the additive public shares
    /// together with the public key and the secret shares.
    #[cfg(all(feature = "taproot", feature = "vrf"))]
    #[test]
    fn taproot_public_shares_match_normalized_public_key() {
        use elliptic_curve::point::AffineCoordinates;
        use k256::ProjectivePoint;

        use crate::common::{get_lagrange_coeff, participant_public_share};

        // About half of the runs negate the key, so 16 runs cover both branches.
        for _ in 0..16 {
            let shares = run_keygen::<2, 3, ProjectivePoint>();
            let public_key = shares[0].public_key;
            assert!(!bool::from(public_key.to_affine().y_is_odd()));

            for share in &shares {
                let sum = share
                    .party_public_shares()
                    .iter()
                    .fold(ProjectivePoint::IDENTITY, |acc, k| acc + k);
                assert_eq!(sum, public_key);

                let coeff = get_lagrange_coeff::<ProjectivePoint>(&share.party_id(), 0..3);
                assert_eq!(
                    ProjectivePoint::GENERATOR * (share.d_i * coeff),
                    share.party_public_shares()[share.party_id() as usize]
                );
            }

            // The two equations `apply_hard_derive` checks for a quorum, here {0, 1}.
            let quorum = [0u8, 1u8];
            let subset_sum = quorum.iter().fold(ProjectivePoint::IDENTITY, |acc, &pid| {
                acc + participant_public_share(
                    &shares[0].party_public_shares()[pid as usize],
                    pid,
                    3,
                    quorum.iter().copied(),
                )
            });
            assert_eq!(subset_sum, public_key);
            for &pid in &quorum {
                let share = &shares[pid as usize];
                assert_eq!(
                    ProjectivePoint::GENERATOR * share.scalar_share_interpolate(quorum.to_vec()),
                    participant_public_share(
                        &share.party_public_shares()[pid as usize],
                        pid,
                        3,
                        quorum.iter().copied(),
                    )
                );
            }
        }
    }

    /// AUDIT-019: same invariant for the Orchard ak sign normalization.
    #[cfg(all(feature = "redpallas", feature = "vrf"))]
    #[test]
    fn redpallas_public_shares_match_normalized_public_key() {
        use crate::common::redpallas::RedPallasPoint;
        use crate::common::utils::support::run_round;
        use crate::keygen::utils::generate_pki;
        use elliptic_curve::Group;
        use rand::{Rng, SeedableRng};

        let (t, n) = (2u8, 3u8);
        for seed in 0..16 {
            let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
            let (party_key_list, party_pubkey_list) = generate_pki(n.into(), &mut rng);
            let parties: Vec<_> = (0..n)
                .map(|idx| {
                    KeygenParty::new(
                        t,
                        n,
                        idx,
                        party_key_list[idx as usize].clone(),
                        party_pubkey_list.clone(),
                        None,
                        None,
                        rng.gen(),
                        None,
                    )
                    .unwrap()
                    .with_orchard_ak_sign_normalize()
                })
                .collect();

            let (actors, msgs): (Vec<_>, Vec<_>) = run_round(parties, ()).into_iter().unzip();
            let (actors, msgs): (Vec<_>, Vec<_>) = run_round(actors, msgs).into_iter().unzip();
            let shares: Vec<Keyshare<RedPallasPoint>> = run_round(actors, msgs);

            for share in &shares {
                assert!(!share.public_key.y_coord_sign_bit_set());
                let sum = share
                    .party_public_shares()
                    .iter()
                    .fold(RedPallasPoint::identity(), |acc, k| acc + k);
                assert_eq!(sum, share.public_key);
            }
        }
    }

    #[cfg(feature = "eddsa")]
    #[test]
    fn session_curve25519() {
        use curve25519_dalek::EdwardsPoint;

        run_dkg_session::<2, 2, EdwardsPoint>();
        run_dkg_session::<2, 3, EdwardsPoint>();
        run_dkg_session::<3, 5, EdwardsPoint>();
        run_dkg_session::<5, 5, EdwardsPoint>();
        run_dkg_session::<5, 10, EdwardsPoint>();
        run_dkg_session::<10, 10, EdwardsPoint>();
        run_dkg_session::<9, 20, EdwardsPoint>();
    }

    #[cfg(feature = "taproot")]
    #[test]
    fn session_taproot() {
        use k256::ProjectivePoint;

        run_dkg_session::<2, 2, ProjectivePoint>();
        run_dkg_session::<2, 3, ProjectivePoint>();
        run_dkg_session::<3, 5, ProjectivePoint>();
        run_dkg_session::<5, 5, ProjectivePoint>();
        run_dkg_session::<5, 10, ProjectivePoint>();
        run_dkg_session::<10, 10, ProjectivePoint>();
        run_dkg_session::<9, 20, ProjectivePoint>();
    }
}

/// Tests with a malicious participant that rewrites its own round-1 state and
/// re-commits to the rewritten data, so the commitment opens correctly.
#[cfg(all(test, feature = "eddsa"))]
mod adversarial {
    use curve25519_dalek::EdwardsPoint;

    use super::*;
    use crate::keygen::utils::setup_keygen;

    type G = EdwardsPoint;
    type R1Party = KeygenParty<R1<G>, G>;
    type R2Party = KeygenParty<R2, G>;

    const ATTACKER: usize = 1;

    /// Run round 0 of a 2-of-3 DKG for every party.
    fn round0() -> Vec<(R1Party, KeygenMsg1)> {
        setup_keygen::<G>(2, 3)
            .map(|p| p.process(()).unwrap())
            .collect()
    }

    /// Recompute the party's commitment after its state was rewritten.
    fn recommit(p: &mut R1Party) -> KeygenMsg1 {
        let commitment = hash_commitment(
            &p.rand_params.session_id,
            p.params.party_id,
            &p.state.big_a_i.coeffs,
            &p.state.c_i_j,
            &p.rand_params.r_i,
            &p.rand_params.chain_code_id,
        );
        p.state.commitment = commitment;

        KeygenMsg1 {
            from_party: p.params.party_id,
            session_id: p.rand_params.session_id,
            commitment,
        }
    }

    /// Run round 1 for every party, all seeing the same round-1 messages.
    fn round1(parties: Vec<(R1Party, KeygenMsg1)>) -> (Vec<R2Party>, Vec<KeygenMsg2<G>>) {
        let msgs1: Vec<_> = parties.iter().map(|(_, m)| *m).collect();
        parties
            .into_iter()
            .map(|(p, _)| p.process(msgs1.clone()).unwrap())
            .unzip()
    }

    /// Run round 2 for every honest party and return their results.
    fn honest_round2(
        parties: Vec<R2Party>,
        msgs2: &[KeygenMsg2<G>],
    ) -> Vec<Result<Keyshare<G>, KeygenError>> {
        parties
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| *idx != ATTACKER)
            .map(|(_, p)| p.process(msgs2.to_vec()))
            .collect()
    }

    #[test]
    fn short_ciphertext_list_is_rejected() {
        let mut r1 = round0();
        r1[ATTACKER].0.state.c_i_j.clear();
        r1[ATTACKER].1 = recommit(&mut r1[ATTACKER].0);

        let (r2, msgs2) = round1(r1);
        for res in honest_round2(r2, &msgs2) {
            assert!(matches!(res, Err(KeygenError::InvalidMsgCount)));
        }
    }

    #[test]
    fn long_ciphertext_list_is_rejected() {
        let mut r1 = round0();
        let extra = r1[ATTACKER].0.state.c_i_j[0];
        r1[ATTACKER].0.state.c_i_j.push(extra);
        r1[ATTACKER].1 = recommit(&mut r1[ATTACKER].0);

        let (r2, msgs2) = round1(r1);
        for res in honest_round2(r2, &msgs2) {
            assert!(matches!(res, Err(KeygenError::InvalidMsgCount)));
        }
    }

    #[test]
    fn misaddressed_ciphertext_is_rejected() {
        let mut r1 = round0();
        r1[ATTACKER].0.state.c_i_j.swap(0, 2);
        r1[ATTACKER].1 = recommit(&mut r1[ATTACKER].0);

        let (r2, msgs2) = round1(r1);
        for res in honest_round2(r2, &msgs2) {
            assert!(matches!(res, Err(KeygenError::InvalidParticipantSet)));
        }
    }

    #[test]
    fn wrong_sender_pid_is_rejected() {
        let mut r1 = round0();
        r1[ATTACKER].0.state.c_i_j[0].sender_pid = 2;
        r1[ATTACKER].1 = recommit(&mut r1[ATTACKER].0);

        let (r2, msgs2) = round1(r1);
        for res in honest_round2(r2, &msgs2) {
            assert!(matches!(res, Err(KeygenError::InvalidParticipantSet)));
        }
    }

    /// AUDIT-001: a sender that encrypts a different chain-code contribution
    /// to one recipient must not make honest parties finish with different
    /// `root_chain_code` values.
    #[test]
    fn chain_code_equivocation_is_detected() {
        use rand::thread_rng;

        const VICTIM: usize = 2;

        let mut r1 = round0();
        {
            let a = &mut r1[ATTACKER].0;
            let ek = find_enc_key(VICTIM as u8, &a.params.party_enc_keys)
                .unwrap()
                .clone();
            let d = a
                .rand_params
                .polynomial
                .evaluate_at(&<G as Group>::Scalar::from((VICTIM + 1) as u64));

            let mut plaintext = [0u8; 64];
            plaintext[..32].copy_from_slice(d.to_repr().as_ref());
            plaintext[32..].copy_from_slice(&[0xAA; 32]);
            assert_ne!(&plaintext[32..], &a.rand_params.chain_code_id);

            a.state.c_i_j[VICTIM] = encrypt_message(
                (&a.params.dec_key, a.params.party_id),
                (&ek, VICTIM as u8),
                &plaintext,
                &mut thread_rng(),
            )
            .unwrap();
        }
        // The attacker commits to its real contribution, as it must commit to one value.
        r1[ATTACKER].1 = recommit(&mut r1[ATTACKER].0);

        let (r2, msgs2) = round1(r1);
        let results = honest_round2(r2, &msgs2);

        // honest parties are 0 and 2; party 2 holds the diverging contribution.
        assert!(results[0].is_ok());
        assert!(matches!(results[1], Err(KeygenError::ProofError)));
    }

    /// Honest runs still agree on `root_chain_code` and public key.
    #[test]
    fn honest_parties_agree_on_chain_code() {
        let (r2, msgs2) = round1(round0());
        let shares: Vec<_> = r2
            .into_iter()
            .map(|p| p.process(msgs2.clone()).unwrap())
            .collect();

        assert!(shares
            .iter()
            .all(|s| s.root_chain_code == shares[0].root_chain_code
                && s.public_key == shares[0].public_key));
    }

    /// AUDIT-005: a sender that shows different (individually valid)
    /// round-1 commitments to different recipients must not get both
    /// recipients to proceed on the same transcript.
    #[cfg(feature = "serde")]
    #[test]
    fn round1_commitment_equivocation_is_detected() {
        const LEFT: usize = 0;
        const RIGHT: usize = 2;

        let mut r1 = round0();

        // Second, equally valid opening of the attacker's state: same
        // polynomial and session id, different blinding value r_i.
        let mut alt = {
            let mut bytes = vec![];
            ciborium::into_writer(&r1[ATTACKER].0, &mut bytes).unwrap();
            ciborium::from_reader::<R1Party, _>(bytes.as_slice()).unwrap()
        };
        alt.rand_params.r_i[0] ^= 0xff;
        let alt_msg1 = recommit(&mut alt);

        let honest_msgs1: Vec<_> = [LEFT, RIGHT].iter().map(|&i| r1[i].1).collect();
        let view =
            |attacker_msg: &KeygenMsg1| vec![honest_msgs1[0], *attacker_msg, honest_msgs1[1]];

        let msgs_left = view(&r1[ATTACKER].1);
        let msgs_right = view(&alt_msg1);

        let (left, left_msg2) = r1.remove(LEFT).0.process(msgs_left.clone()).unwrap();
        let (att_left, att_left_msg2) = r1.remove(0).0.process(msgs_left).unwrap();
        let (right, right_msg2) = r1.remove(0).0.process(msgs_right.clone()).unwrap();
        let (_att_right, att_right_msg2) = alt.process(msgs_right).unwrap();
        drop(att_left);

        // Each honest party sees its own side of the attacker's equivocation.
        let to_left = vec![left_msg2.clone(), att_left_msg2, right_msg2.clone()];
        let to_right = vec![left_msg2, att_right_msg2, right_msg2];

        assert!(matches!(
            left.process(to_left),
            Err(KeygenError::InvalidParticipantSet)
        ));
        assert!(matches!(
            right.process(to_right),
            Err(KeygenError::InvalidParticipantSet)
        ));
    }

    /// AUDIT-006: adding a torsion point to the Feldman coefficients must
    /// not yield a torsioned group public key; honest parties abort.
    #[test]
    fn torsion_injection_in_dkg_is_rejected() {
        use curve25519_dalek::constants::EIGHT_TORSION;

        let mut r1 = round0();
        for point in r1[ATTACKER].0.state.big_a_i.coeffs.iter_mut() {
            *point += EIGHT_TORSION[1];
        }
        r1[ATTACKER].1 = recommit(&mut r1[ATTACKER].0);

        let (r2, msgs2) = round1(r1);
        for res in honest_round2(r2, &msgs2) {
            assert!(matches!(res, Err(KeygenError::ProofError)));
        }
    }
}
