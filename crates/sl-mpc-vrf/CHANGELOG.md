# Changelog

All notable changes to `sl-mpc-vrf` are documented in this file.

## [Unreleased]

## [0.2.0-rc.1] - 2026-12-08

Version note: `0.1.0` was released before the `0.1.0-pre.N` series, which semver orders below
it. This release moves to `0.2.0` so the version increases.

### Breaking

- VRF DKG is wire-incompatible with earlier versions (AUDIT-202): a DKG with mixed versions
  aborts. VRF evaluation without a purpose is unchanged and interoperates.
- Serialised DKG `Context` and eval `Context` values from earlier versions do not deserialise
  (new fields `nonce_seed`, `round2_complete`, `purpose`). Existing `VrfKeyshare` values load
  unchanged.
- `P2pShare` is no longer `Copy`, eval `Context` is no longer `Clone`, `VrfKeyshare` implements
  `Drop`.
- Requires `sl-mpc-derive` 0.2.0.

### Added

- AUDIT-207: `eval::Context::with_purpose`. The output becomes
  `RO("SL-VRF-Output" ‖ purpose ‖ output_bits ‖ z)` and the purpose is part of the round-0
  consistency hash (a mixed quorum aborts). The default output (`RO(z)`) is unchanged. The serde
  layout of `eval::Context` gains a `purpose` field.
### Fixed

- AUDIT-206: Lagrange / evaluation-point arithmetic widens party ids to `u64` before adding 1
  everywhere in the DKG; regression tests cover id 255.
- AUDIT-205: DKG `Context::round2_in` is single-use. A successful call wipes the dealing secrets
  and sets `round2_complete`; later calls return `InvalidState`. A failed call leaves the context
  usable for a retry.
- AUDIT-204: secrets are wiped. `P2pShare` is `ZeroizeOnDrop` and no longer `Copy`; the DKG
  dealing polynomial is stored in a zeroizing `SecretPolynomial` (same serde layout) and
  `Context` wipes polynomial, shares, nonce seed and chain-code contribution on drop;
  `VrfKeyshare` wipes `d_i` on drop; eval `Context` wipes its share and nonce seed on drop and is
  no longer `Clone`. Round-2 plaintext and scalar temporaries are zeroized. Docs state that
  serialized `Context` / `VrfKeyshare` state is secret.
- AUDIT-202: VRF DKG `final_sid` now covers every sender's round-1 commitment
  (`SL-VRF-DKG-Commitments`). A dealer that sends different commitments to different parties can
  no longer make honest parties finish with different keys: they derive different session ids and
  reject each other's round-2 messages. **Wire-incompatible** with earlier pre-releases.
- VRF eval [`Context::round0_in`](src/eval/context.rs) rejects re-entry once `round0_complete`
  is set (was checking only `msg0_generated`), closing a DH-tuple proof nonce-reuse path that
  could extract `λ_j · d_j`.
- DH-tuple proof RNG in VRF eval is derived from `SHA256("SL-VRF-DH-Tuple-Nonce" ‖ seed ‖
  final_session_id ‖ pid_list)` instead of `ChaCha20Rng::from_seed(seed)` alone.
- VRF DKG [`Context::round1_in`](src/dkg/context.rs) likewise rejects re-entry after
  `round1_complete`, and binds DLog proof nonces to `session_id ‖ final_sid`.

### Changed

- AUDIT-203: documented that `VrfKeygenMsg2` / `P2pShare` carry plaintext Shamir shares and must be
  encrypted per recipient (type docs, `round1_in`, crate README); the root README no longer calls
  the VRF DKG messages "broadcast". No wire change.
- `VrfKeygenMsg2` is a per-recipient P2P opening (`to_party` + single `share`) instead of a broadcast `c_i_list`. Hosts must encrypt each message to `to_party`.
- Round-1 `hash_commitment` covers the public polynomial, `r_i`, and `chain_code_id` (Shamir shares are checked with Feldman).
- [`VrfKeygenMsg2`](src/dkg/messages.rs) carries public `chain_code_id`; round 2 requires it to match `share.data[32..]`.
- [`Context::round1_in`](src/dkg/context.rs) returns `Vec<VrfKeygenMsg2>` (one message per party).
- [`Context::round2_in`](src/dkg/context.rs) requires every inbound message to be addressed to this party.

[0.2.0-rc.1]: https://github.com/silence-laboratories/multi-party-schnorr/compare/sl-mpc-vrf/v0.1.0-pre.2...sl-mpc-vrf/v0.2.0-rc.1

## [0.1.0-pre.2] - 2026-05-27

### Changed

- VRF DKG P2P shares are plaintext ([`P2pShare`](src/dkg/crypto.rs)) instead of `crypto_box` ciphertexts; removed `generate_pki`, `encrypt_message`, and `decrypt_message`.
- [`VrfDkgContext::new`](src/dkg/context.rs) takes only [`Party`](src/dkg/context.rs) and an RNG (no encryption key material).
- The `serde` feature also enables `sl-mpc-mate/serde`, so DKG [`Party`](src/dkg/context.rs) and [`Context`](src/dkg/context.rs) can be serialized when `serde` is enabled.

### Fixed

- [`sl-mpc-derive`](https://crates.io/crates/sl-mpc-derive) is now a required dependency (not optional) so consumers using `default-features = false` still compile.

### Added

- VRF eval integration tests: 2-of-3 and 3-of-3 quorums, deterministic output checks, and malformed keyshare rejection.

### Dependencies

- Requires [`sl-mpc-derive`](https://crates.io/crates/sl-mpc-derive) **0.1.0** with the `vrf` feature.

## [0.1.0] - 2026-05-27

### Added

- Initial release: threshold MPC VRF on Ristretto per the [Coinbase MPC VRF spec](https://github.com/coinbase/cb-mpc/blob/master/docs/spec/vrf-spec.pdf).
- **VRF DKG** (`dkg`): Shamir key generation with encrypted round-1 payloads, discrete-log proofs, and [`VrfKeyshare`](src/dkg/messages.rs) output.
- **VRF evaluation** (`eval`): three-round MPC protocol with [`VrfOutput`](src/eval/context.rs).
- **DH-tuple proofs** (`dh_tuple`) and shared **crypto** / **transcript** helpers.
- Optional **`serde`** feature for wire message serialization.
- Dependency on [`sl-mpc-derive`](https://crates.io/crates/sl-mpc-derive) `0.1.0` with the `vrf` feature.

[0.1.0-pre.2]: https://github.com/silence-laboratories/multi-party-schnorr/compare/sl-mpc-vrf/v0.1.0...sl-mpc-vrf/v0.1.0-pre.2
[0.1.0]: https://github.com/silence-laboratories/multi-party-schnorr/releases/tag/sl-mpc-vrf/v0.1.0
