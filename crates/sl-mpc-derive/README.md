# sl-mpc-derive

Helper crate for MPC signing derivation: a keyed random oracle (RoHMAC-SHA256), hash-to-curve for Edwards25519 and Ristretto255, Lagrange helpers, and the local computation that turns a VRF output into a tweaked signing keyshare ("hard derivation"). This crate has no network protocol of its own — no rounds, no messages and no state machine. The VRF evaluation that produces the output consumed here lives in [`sl-mpc-vrf`](../sl-mpc-vrf/), and host libraries (for example [`multi-party-schnorr`](https://github.com/silence-laboratories/multi-party-schnorr)) wrap these helpers in their own session APIs.

## Modules

| Module | Role |
|--------|------|
| [`oracle`](src/oracle.rs) | RoHMAC-SHA256 random oracle: `ro_hash_string` (spec-compatible, prefix property across lengths) and `ro_hash_string_labeled` (purpose- and length-bound) |
| [`hash_to_curve`](src/hash_to_curve/) | Hash-to-curve traits, `EdwardsRo`, `try_hash_bytes_to_point` |
| [`impls`](src/impls/) | Curve-specific implementations: Edwards25519, Ristretto255 (`VrfPoint`), secp256k1 hard-derive signing hooks |
| [`hard_derive`](src/hard_derive.rs) | `HardDeriveOutput::apply_hard_derive` — VRF output → `Δ` tweak of the root signing keyshare |
| [`math`](src/math.rs) | Lagrange helpers (`get_lagrange_coeff`, `participant_public_share`, `shamir_share_from_additive_share`) |
| [`protocol`](src/protocol.rs) | Output-length and field-size constants (`ED25519_VRF_OUTPUT_BITS`, `HARD_DERIVE_DELTA_BYTES`, …) |
| [`traits`](src/traits/) | `GroupElem`, `HardDeriveRoot`, `HardDeriveSigning` traits |

## Features

| Feature | Description |
|---------|-------------|
| `eddsa` | Edwards/Ristretto curve types, oracle and hash-to-curve |
| `vrf` | Hard derivation (`hard_derive`); implies `eddsa` |
| `k256` | secp256k1 hard-derive signing hooks (VRF stays on Ristretto; no k256 hash-to-curve) |

The `k256` feature builds without `eddsa`. There is no `serde` feature: the types in this crate are not serializable by design (`HardDeriveOutput` holds a secret share and is redacted in `Debug` and wiped on drop).

## Usage sketch

```rust
use sl_mpc_derive::{HardDeriveOutput, HardDeriveRoot};

// Root signing keyshare + VRF output `y` (640 bits) + participating party ids.
let output = HardDeriveOutput::apply_hard_derive(
    &root_keyshare,
    &vrf_output,
    vrf_threshold,
    &participant_ids,
)?;
// output.xi_prime (secret), output.public_key_prime,
// output.party_public_shares_prime, output.chain_code
```

Inputs are validated and the result is self-checked: at least `max(threshold, root.threshold())` participants, one public share per party, the local party in the set, `Σ_{j∈S} K_j' = pk'` and `xi_prime·G = K_i'`. Violations return `HardDeriveError`, never a silently inconsistent keyshare.

**One VRF key per purpose.** The plain oracle (`ro_hash_string`) is spec-compatible and has a prefix property across lengths, so a plain VRF output and a hard-derivation secret over the same bytes are identical. Use the labeled oracle (or the host crate's purpose-separated API) and a separate VRF key when a VRF key is used for more than one purpose.

## Building

From the workspace root:

```bash
cargo build -p sl-mpc-derive
cargo test -p sl-mpc-derive
```

With specific features:

```bash
cargo build -p sl-mpc-derive --features vrf
cargo build -p sl-mpc-derive --features k256
```

## License

Licensed under the Silence Laboratories License Agreement. See [`LICENSE`](../../LICENSE) in the repository root.
