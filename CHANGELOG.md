# Changelog



## [Unreleased]

## [2.0.0-rc.1] - 2026-12-08

Workspace crates released together: `sl-mpc-derive` 0.2.0, `sl-mpc-vrf` 0.2.0-rc.1,
`sl-mpc-mlsag` 0.1.0-pre.2.

### Breaking

Compared with 1.3.0-pre.15:

- **Protocol (mixed versions abort).** DKG, key refresh / recovery / import, signing (EdDSA,
  Taproot, RedPallas), quorum change and VRF DKG now hash more data into their commitments and
  session ids (AUDIT-001, AUDIT-005, AUDIT-202). Message layouts are unchanged, but a session in
  which some parties run 1.3.x and others run 2.0 aborts (`ProofError`, `InvalidSessionId`,
  `InvalidParticipantSet`). VRF evaluation, hard derivation with `HardDeriveParty::new` and
  RedPallas re-randomisation are unaffected.
- **Persisted protocol states.** A DKG / refresh / signing state saved mid-session by 1.3.x
  cannot be completed with 2.0. Serialised VRF DKG and VRF eval `Context` values from earlier
  versions do not deserialise (new fields without defaults).
- **API.**
  - `GroupElem` requires the new `ValidPoint` trait, and the public generic types
    (`Keyshare`, `KeygenParty`, `SignerParty`, quorum-change types, `KeyRefreshData`, messages)
    bound `G: ValidPoint`. Custom curve types must implement it.
  - New error variants on enums that are not `#[non_exhaustive]`: `SignError::InvalidSessionId`,
    `DeriveError::InvalidDerivationPath`, `RerandError::{ZeroAlpha, IdentityRk,
    InvalidAlphaEncoding, RkMismatch}`, `HardDeriveError::{MismatchedPublicShares,
    LocalPartyNotParticipating, InconsistentKeyshare}`.
  - `sl-mpc-derive`: `HardDeriveOutput` no longer implements `PartialEq` / `Eq` / derived
    `Debug` and implements `Drop`, so its fields cannot be moved out.
  - `sl-mpc-vrf`: `P2pShare` is no longer `Copy`, eval `Context` is no longer `Clone`,
    `VrfKeyshare` implements `Drop`.
- **Stricter hard derivation.** `apply_hard_derive` requires the local party in the
  participating set and at least `max(threshold, root.threshold())` participants, and rejects a
  root keyshare whose public shares do not add up to its public key (`InconsistentKeyshare`).

### Migration

1. **Upgrade every party together.** Do not run DKG, refresh, quorum change, signing or VRF DKG
   sessions across versions.
2. **Drain in-flight sessions** (finish or discard saved protocol states) before upgrading.
3. **Existing keyshares need no conversion.** The `Keyshare` and `VrfKeyshare` serialisation is
   unchanged: old keyshares load, sign, soft-derive, refresh, re-randomise and evaluate the VRF
   with the same results.
4. **secp256k1 (Taproot) keyshares built with the `vrf` feature: check for AUDIT-019.** About
   half of the keys generated before this release have `party_public_shares` that add up to
   `-public_key` (the even-Y normalisation negated the key but not the stored public shares).
   - Detect with `Σ keyshare.party_public_shares() == -keyshare.public_key()` on any one
     party's keyshare.
   - Signing with such a key is unaffected, but hard derivation now fails with
     `InconsistentKeyshare`.
   - Fix: run a key refresh with all parties on 2.0. It keeps `public_key` and
     `root_chain_code`, so hard derivation afterwards yields the same child keys as before.
   - Child keyshares already derived from such a root sign correctly and can be kept. If they are
     re-derived after the refresh, every party must re-derive and replace its child keyshare at
     the same time: re-derived shares cannot be mixed with old ones in one signing session.
   - Orchard keys created with `with_orchard_ak_sign_normalize()` can carry the same
     inconsistency; it has no effect today because RedPallas has no hard derivation.
5. **Keep `HardDeriveParty::new`** for existing keys. `new_domain_separated` derives different
   keys.
6. **Update integrations** for the API changes above; prefer the new `try_new*` constructors for
   derivation paths from untrusted input.

### Added

- `HardDeriveParty::new_domain_separated` and `VrfParty::with_purpose` (AUDIT-207): opt-in purpose
  label for the VRF output. `HardDeriveParty::new` is unchanged; derived keys of
  `new_domain_separated` differ from `new`, and a quorum that mixes the two aborts with a
  consistency-hash mismatch.
- RedPallas orchestrator-sampled rerand helpers in [`keygen::rerandomize`](src/keygen/rerandomize.rs):
  [`apply_alpha`](src/keygen/rerandomize.rs) / [`apply_alpha_bytes`](src/keygen/rerandomize.rs),
  [`decode_alpha`](src/keygen/rerandomize.rs), [`derive_rk`](src/keygen/rerandomize.rs),
  [`verify_rk`](src/keygen/rerandomize.rs). Rejects zero α, identity `rk`, and non-canonical
  encodings (`ZeroAlpha`, `IdentityRk`, `InvalidAlphaEncoding`, `RkMismatch`).
- `SignerParty::try_new` / `try_new_with_format` (EdDSA, Taproot, RedPallas) and
  `DeriveParty::try_new`: fallible constructors that return
  `SignError::InvalidKeyDerivation` / `DeriveError::InvalidDerivationPath` for a derivation
  path that cannot be applied (hardened component, `Bip32Public` on RedPallas, unparsable
  string). `new` / `new_with_format` keep their signatures and now document that they panic.

### Changed

- Distributed [`RerandParty`](src/keygen/rerandomize.rs) round 2 now applies the shared
  α via [`apply_alpha`](src/keygen/rerandomize.rs) (same tweak math; adds H2 checks).

### Fixed

- AUDIT-019: with the `vrf` feature, the Taproot even-Y normalization and the Orchard `ak`
  sign normalization at the end of key generation (DKG, refresh, recovery, key import) negated
  the public key and the secret share but left `Keyshare::party_public_shares` unchanged, so the
  stored shares added up to the negated key and hard derivation of such a key failed with
  `InconsistentKeyshare`. The shares are now negated together with the key, and
  `KeygenParty<R2>::process` aborts if the public shares do not add up to the public key or do
  not match the local share. Keyshares created before this fix whose public shares add up to
  `-public_key` need every entry negated (or a key refresh).
- `sl-mpc-derive` AUDIT-104: new `ro_hash_string_labeled(label, parts, t_bits)` binds a purpose and
  the output length into the oracle input, so outputs of different purposes or lengths are
  unrelated (no shared prefix). `ro_hash_string` is unchanged and now documents its prefix
  property. The VRF purpose mode (`with_purpose`, `new_domain_separated`) uses the labeled oracle.
- `sl-mpc-derive` AUDIT-103: Lagrange helpers compute `id + 1` in `u64` (earlier hardening); added
  regression tests for id 255 and documented the distinct-ids contract and why the inversions
  cannot fail for `u8` ids.
- `sl-mpc-derive` AUDIT-102: `apply_hard_derive` requires at least `max(threshold,
  root.threshold())` participants, one public share per party and the local party in the set
  (`InvalidThreshold`, `MismatchedPublicShares`, `LocalPartyNotParticipating`), and self-checks
  `Σ_{j∈S} K_j' = pk'` and `xi_prime·G = K_i'` (`InconsistentKeyshare`). New `HardDeriveError`
  variants.
- `sl-mpc-derive` AUDIT-101: `HardDeriveOutput` no longer derives `PartialEq`/`Eq`, its `Debug`
  redacts `xi_prime` and `chain_code`, and both are overwritten on drop.
- AUDIT-004: `KeygenParty<R2>::process` rejects a `KeygenMsg2` whose `c_i_list` does not
  hold exactly `n` ciphertexts addressed `from_party -> index` (`InvalidMsgCount` /
  `InvalidParticipantSet`) instead of panicking on an out-of-bounds index.
- AUDIT-005: the final session id of DKG, signing and quorum change now also hashes the
  round-1 commitments of all parties
  ([`calculate_final_session_id_with_commitments`](src/common/utils.rs)). A sender that
  equivocates on its round-1 commitment (no reliable broadcast) makes honest parties
  disagree on `final_sid`, and round 2 aborts. Wire formats are unchanged; the derived
  session ids are, so all participants of one run must use the same version. Integrators
  should still provide a broadcast channel.
- AUDIT-001: the DKG round-1 commitment now also binds the sender's chain-code
  contribution (`chain_code_id`). Each recipient checks it against the value inside its own
  ciphertext, so a sender that encrypts different contributions to different parties makes
  an honest party abort (`ProofError`) instead of yielding diverging `root_chain_code`
  values. Wire format is unchanged; the commitment hash is, so all DKG participants must run
  the same version.
- AUDIT-003 (documentation + hardening, accepted residual risk): `SignEntropy` and the
  signing `Params` are now zeroised on drop (nonce share, seeds, shamir share and additive
  offset), so a state consumed by a failing `process` does not leave secrets in memory.
  `SignerParty` and `SignEntropy` now document the single-use contract in rustdoc and the
  README: a serialised signing state must be processed exactly once, or stored in
  single-use, rollback-protected storage and deleted after use. Re-running a stored
  `R0`/`R1` state with different inbound messages still leaks the share and is the host's
  responsibility to prevent.
- AUDIT-006: prime-order subgroup validation for Ed25519 points. New
  [`ValidPoint::is_valid_public_point`](src/common/mod.rs) hook
  (`GroupElem` now requires it): `EdwardsPoint` checks
  `is_torsion_free()`, prime-order curves (`secp256k1`, Pallas) accept any
  point. Enforced at `serde_point` / `serde_vec_point` deserialization,
  `DLogProof::verify` (proof commitment `t` and statement `y`), DKG round 2
  (Feldman coefficients), EdDSA signing round 2 (peer nonce `R_j`), and
  quorum change round 2 (Feldman coefficients). This rejects mixed-order
  points that previously passed Feldman/DLog checks whenever the torsion
  cancelled; no wire format change. Custom `GroupElem` implementations
  outside the crate must now also implement `ValidPoint`.
- [`sl-mpc-vrf`](crates/sl-mpc-vrf/): VRF eval / DKG re-entry guards and transcript-bound
  proof nonces (see that crate’s changelog). EdDSA keygen/sign DLog nonces already mixed
  `final_sid` into the RNG seed; MLSAG DH-tuple proof nonces now do the same.
- AUDIT-008: signing and re-randomisation round 1 reject a peer id that is not below
  `total_parties` (`InvalidParticipantSet`), and the Lagrange coefficient code evaluates
  `id + 1` in `u64`, so id 255 no longer overflows `u8` (panic with overflow checks, a zero
  coefficient and an invalid signature without them).
- AUDIT-010: Taproot `SignReady` / `PartialSign` `process` return `SignError`
  (`InvalidDigest`, `InvalidKeyDerivation`, `InvalidThreshold`) instead of panicking on a
  tampered persisted state (message that is not 32 bytes, identity public key, empty
  participant list).
- AUDIT-013: signing rounds 2 and 3 compare the `session_id` of every `SignMsg2` /
  `SignMsg3` with the receiver's final session id and return the new
  `SignError::InvalidSessionId(party)`. A stale or foreign partial signature is rejected
  early and the sender is named. A malicious but in-session partial signature still surfaces
  as `InvalidSignature` (per-party verification is not implemented).
- AUDIT-018: `QCPartyOldToNew` now compares the root chain code forwarded by each old
  party with its own (`InvalidRootChainCode`) instead of collecting it and never checking;
  `QCPartyNew` no longer indexes an empty chain-code list. Signing round 1 returns the
  previously unused `SignError::DuplicateSessionId` when two participants announce the
  same session id. (The `EncryptedData` sender/receiver check of this finding was fixed
  with AUDIT-004.)
- AUDIT-016: the keygen session helpers return `SessionError::Encode` instead of silently
  truncating the payload offset to `u16`, and `SessionError` documents the storage
  requirements (authenticated, single-use, bound to a state id; decrypt before parsing the
  associated data).
- AUDIT-017 (documentation): the `seed` parameter of `KeygenParty::new`, the three
  `QCParty*::new` constructors and `server_init` documents that it is the sole source of
  randomness and must be fresh, secret and never reused.

[2.0.0-rc.1]: https://github.com/silence-laboratories/multi-party-schnorr/compare/multi-party-schnorr/v1.3.0-pre.6...multi-party-schnorr/v2.0.0-rc.1

## [1.3.0-pre.6] - 2026-06-26

### Changed

- [`Bip32Public`](src/common/soft_derive.rs) soft derivation now follows the Cardano BIP32-Ed25519 scheme using **two** HMAC-SHA512 evaluations keyed by the parent chain code (instead of a single HMAC): child key = `HMAC(chain_code, 0x02 || pk (32 bytes) || child index LE)[0..32]` and child chain code = `HMAC(chain_code, 0x03 || pk (32 bytes) || child index LE)[32..64]` (Ed25519 / Taproot).
- New [`ChildHmacData`](src/common/soft_derive.rs) enum (`Joint` / `Separate`) lets each [`SoftDeriveChildHmac`](src/common/soft_derive.rs) format choose the single- or two-HMAC layout; [`Legacy`](src/common/soft_derive.rs) stays single-HMAC.

### Added

- Soft-derivation format unit tests for `Joint` vs `Separate` bodies (prefix bytes, hardened-child rejection, RedPallas unsupported) and a BIP32-Ed25519 (Cardano) `m/0/1/2` derivation test vector.

### Breaking

- `Bip32Public` derived keys and chain codes change versus the previous single-HMAC `0x03` layout; child keys derived with the old scheme are not compatible.

[1.3.0-pre.6]: https://github.com/silence-laboratories/multi-party-schnorr/compare/multi-party-schnorr/v1.3.0-pre.3...multi-party-schnorr/v1.3.0-pre.6

## [1.3.0-pre.3] - 2026-06-11

### Added

- Workspace crate [`sl-mpc-vrf`](crates/sl-mpc-vrf/) (`0.1.0-pre.2`): shared threshold VRF **DKG** and **eval** wire protocols on Ristretto.
- [`vrf::dkg`](src/vrf/dkg.rs): Shamir VRF DKG (Protocol 12) via [`VrfDkgParty`](src/vrf/dkg.rs), [`VrfDkgR0`](src/vrf/dkg.rs) / [`VrfDkgR1`](src/vrf/dkg.rs) / [`VrfDkgR2`](src/vrf/dkg.rs), [`VrfKeygenMsg1`](src/vrf/dkg.rs) / [`VrfKeygenMsg2`](src/vrf/dkg.rs), and [`setup_vrf_keygen`](src/vrf/dkg.rs).
- [`run_vrf_keygen`](src/vrf/dkg.rs) test helper (`test-support`) for local VRF DKG runs.
- VRF eval integration tests (2-of-3 / 3-of-3 quorums, malformed keyshare rejection).

### Changed

- **`vrf` feature** now depends on [`sl-mpc-vrf`](crates/sl-mpc-vrf/) `0.1.0-pre.2` (with `serde`); VRF DKG and eval in this crate are thin [`Round`] adapters over `sl_mpc_vrf`.
- **VRF DKG protocol**: dedicated Shamir VRF DKG replaces EdDSA-style [`KeygenParty`](src/keygen/dkg.rs) on [`VrfPoint`](src/derive/impls/ristretto.rs); P2P shares are **plaintext** (no `crypto_box` / PKI for VRF keygen).
- [`setup_vrf_keygen`](src/vrf/dkg.rs) returns `Result<Vec<VrfDkgParty<VrfDkgR0>>, VrfKeygenError>` instead of panicking on invalid `(t, n)`.
- [`VrfOutput`](src/vrf/eval.rs) is re-exported from `sl_mpc_vrf`; VRF eval logic moved out of this crate.
- DH-tuple proof helpers used by VRF eval moved to `sl_mpc-vrf`; `sl-transcript` is no longer a direct dependency of `multi-party-schnorr`.
- Hard-derivation tests obtain VRF keyshares from [`run_vrf_keygen`](src/vrf/dkg.rs) rather than [`run_keygen`](src/common/utils.rs) on `VrfPoint`.

### Breaking

- **VRF DKG wire format and session API changed** (`VrfKeygenMsg1` / `VrfKeygenMsg2`, no encryption keys). WASM and host integrations must use the new VRF DKG path before hard derivation.
- VRF key material from the old `KeygenParty<VrfPoint>` DKG is **not** compatible with the new Shamir VRF DKG output.

[1.3.0-pre.3]: https://github.com/silence-laboratories/multi-party-schnorr/compare/multi-party-schnorr/v1.3.0-pre.2...multi-party-schnorr/v1.3.0-pre.3

## [1.3.0-pre.2] - 2026-06-04

### Added

- Pluggable **soft-derivation HMAC layouts** via marker types [`Legacy`](src/common/soft_derive.rs) and [`Bip32Public`](src/common/soft_derive.rs), with the [`SoftDeriveChildHmac`](src/common/soft_derive.rs) trait.
- [`Keyshare::derive_with_offset`](src/keygen/messages.rs) and [`Keyshare::derive_child_pubkey`](src/keygen/messages.rs) select the HMAC layout via a type parameter (e.g. `derive_with_offset::<Legacy>(path)`).
- [`SignerParty::new_with_format`](src/sign/shared_rounds.rs) for explicit format at sign setup (`new_with_format::<_, Bip32Public>(...)`); [`SignerParty::new`](src/sign/shared_rounds.rs) defaults to `Legacy`.
- [`DeriveParty<G, F>`](src/soft_derive.rs) is generic over the format marker (`PhantomData<F>`).

### Changed

- Soft derivation: HMAC **key** is parent chain code; **message** is built by the selected format (`Legacy`: pubkey bytes + child index BE; `Bip32Public`: `0x02 || pk[32] || child index LE` on Ed25519/Taproot; not supported on RedPallas).
- Signing tests exercise `SignerParty::new`, `new_with_format::<_, Legacy>`, and `new_with_format::<_, Bip32Public>`; internal helpers share `finish_sign_rounds` to avoid duplicating MPC round loops.

[1.3.0-pre.2]: https://github.com/silence-laboratories/multi-party-schnorr/compare/d113ca2999dcd183d53487867f928993d49a555f...HEAD

## [1.3.0-pre.1] - 2026-05-27

### Added

- **`vrf` feature**: threshold MPC VRF on Ristretto ([Coinbase MPC VRF spec](https://github.com/coinbase/cb-mpc/blob/master/docs/spec/vrf-spec.pdf)), exposed under [`crate::vrf`](src/vrf/).
- **`sl-mpc-derive` companion crate** ([`crates/sl-mpc-derive`](crates/sl-mpc-derive/), `0.1.0`) for VRF-backed **hard derivation** of child threshold signing keys (Ed25519 and secp256k1).
- [`MpcDeriveInit::with_ristretto_vrf`](src/vrf/hard_derivation.rs), [`HardDeriveParty`](src/vrf/hard_derivation.rs), and `keyshare_after_hard_derive` entry points.
- Per-party VRF additive public shares on `Keyshare` when `vrf` is enabled.
- README section on threshold MPC VRF and hard derivation.

[1.3.0-pre.1]: https://github.com/silence-laboratories/multi-party-schnorr/compare/7511971e757a2260afa797283cf239c9cdfd5f19...d113ca2999dcd183d53487867f928993d49a555f

## [1.2.0-pre.1] - 2026-02-10

### Added

- **`redpallas` feature**: threshold RedDSA signing over Pallas (Zcash Orchard–compatible; verifiable with the `reddsa` crate).
- Re-randomization support for RedPallas key material.

### Changed

- Serde support for RedPallas signing types and messages ([#40](https://github.com/silence-laboratories/multi-party-schnorr/pull/40)).

[1.2.0-pre.1]: https://github.com/silence-laboratories/multi-party-schnorr/compare/multi-party-schnorr/v1.1.0...7511971e757a2260afa797283cf239c9cdfd5f19

## [1.1.0] - 2026-01-13

### Added

- **DKG session** API ([#34](https://github.com/silence-laboratories/multi-party-schnorr/pull/34)).
- **Server session** API for orchestrating protocol rounds ([#38](https://github.com/silence-laboratories/multi-party-schnorr/pull/38)).
- `Serialize` / `Deserialize` for `KeygenParty` and signing party state ([#32](https://github.com/silence-laboratories/multi-party-schnorr/pull/32)).

### Changed

- Minimum supported Rust version bumped (see `rust-version` in `Cargo.toml`) ([#33](https://github.com/silence-laboratories/multi-party-schnorr/pull/33)).

[1.1.0]: https://github.com/silence-laboratories/multi-party-schnorr/compare/1.0.0-beta...multi-party-schnorr/v1.1.0

## [1.0.0-beta] - 2025-05-09

### Added

- `Keyshare::final_session_id` and optional `keyshare-session-id` feature for DSG session-id derivation ([#25](https://github.com/silence-laboratories/multi-party-schnorr/pull/25)).
- `SECURITY.md` and expanded README / license packaging ([#30](https://github.com/silence-laboratories/multi-party-schnorr/pull/30)).

### Fixed

- Post-audit fixes ([#22](https://github.com/silence-laboratories/multi-party-schnorr/pull/22)).
- Key refresh respects `root_chain_code` from callers ([#24](https://github.com/silence-laboratories/multi-party-schnorr/pull/24)).
- Chain code handling for parties with lagging key shares ([#27](https://github.com/silence-laboratories/multi-party-schnorr/pull/27)).
- Typo: `reset_constant()` vs `reset_contant()` ([#29](https://github.com/silence-laboratories/multi-party-schnorr/pull/29)).

[1.0.0-beta]: https://github.com/silence-laboratories/multi-party-schnorr/compare/v0.1.2-beta...1.0.0-beta

## [0.1.2-beta] - 2025-02-18

### Added

- **Quorum change**: add or remove participants while preserving the threshold key ([#13](https://github.com/silence-laboratories/multi-party-schnorr/pull/13)).
- **Soft derivation** with BIP32-style chain codes ([#12](https://github.com/silence-laboratories/multi-party-schnorr/pull/12)).

### Fixed

- Taproot signing ([#17](https://github.com/silence-laboratories/multi-party-schnorr/pull/17)).
- Encryption of root chain messages in refresh ([#18](https://github.com/silence-laboratories/multi-party-schnorr/pull/18)).
- Chain code propagation during quorum change ([#16](https://github.com/silence-laboratories/multi-party-schnorr/pull/16)).
- Serialization of `KeyRefreshData<ProjectivePoint>` ([#15](https://github.com/silence-laboratories/multi-party-schnorr/pull/15)).

[0.1.2-beta]: https://github.com/silence-laboratories/multi-party-schnorr/compare/v0.1.0-beta...v0.1.2-beta

## [0.1.0-beta] - 2025-02-07

### Fixed

- Post-audit fixes ([#11](https://github.com/silence-laboratories/multi-party-schnorr/pull/11)).

[0.1.0-beta]: https://github.com/silence-laboratories/multi-party-schnorr/releases/tag/v0.1.0-beta
