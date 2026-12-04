// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

//! Threshold Taproot signatures must be valid on Pearl (https://github.com/pearl-research-labs/pearl).
//!
//! Pearl spends Taproot outputs by the key path, as Bitcoin does (BIP-340, BIP-341, BIP-86). Each
//! vector gives the output key that Pearl derives from an MPC public key and the hash that Pearl
//! signs for a transaction spending it. Every quorum's signature must verify for that output key.
//!
//! The output keys and signing hashes were computed with Pearl's node code at commit 81327bd. Pearl's
//! script engine accepted MPC signatures from every quorum for each vector, and rejected them once
//! the transaction was changed.

use std::sync::Arc;

use derivation_path::DerivationPath;
use k256::{
    elliptic_curve::{sec1::ToEncodedPoint, PrimeField},
    schnorr::{Signature, VerifyingKey},
    ProjectivePoint, Scalar,
};
use signature::hazmat::PrehashVerifier;

use multi_party_schnorr::{
    common::{schnorr_split_private_key, utils::support::run_round, Legacy},
    keygen::{utils::setup_refresh, Keyshare},
    sign::SignerParty,
};

/// Every quorum of the 2-of-3 key shares.
const QUORUMS: &[&[usize]] = &[&[0, 1], &[0, 2], &[1, 2], &[0, 1, 2]];

/// Private key of the BIP-341 wallet test vector `keyPathSpending[0]`, input 0.
const PRIVATE_KEY: &str = "6b973d88838f27366ed61c9ad6367663045cb456e28335c109e30717ae0c6baa";

/// Chain code of the imported key, used by the derived-path vectors.
const CHAIN_CODE: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

struct PearlVector {
    /// Derivation path of the signing key.
    path: &'static str,
    /// Public key derived by this library at `path`, compressed.
    internal_key: &'static str,
    /// Taproot output key Pearl derives from `internal_key`, x-only.
    output_key: &'static str,
    /// Hash Pearl signs for a transaction spending `output_key`.
    sighash: &'static str,
}

/// Vectors at derived paths, covering each parity of the internal and output keys.
const PEARL_VECTORS: &[PearlVector] = &[
    // prl1p2wsldez5mud2yam29q22wgfh9439spgduvct83k3pm50fcxa5dpsvkzy5q, internal key Y even, output key Y odd
    PearlVector {
        path: "m",
        internal_key: "02d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d",
        output_key: "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343",
        sighash: "9c2e9ba8b8a7f5ff3c2b11e12e361334c0cb713e02cbb88211a3ef4efb34a4a8",
    },
    // prl1p9m62x3ctl9slm3p378sd5qf3cg66j5hgvvcs442cnl6g7lpv0szqpnjzds, internal key Y even, output key Y even
    PearlVector {
        path: "m/0",
        internal_key: "02e6e77ed3410491ea46a0d095e781aa028d568d95b5e5f748a41c8f5536796199",
        output_key: "2ef4a3470bf961fdc431f1e0da0131c235a952e863310ad5589ff48f7c2c7c04",
        sighash: "b683fb1d4e81c6eca48361c5c4178f8950388b34944a6ca27e29cdae8022c8bd",
    },
    // prl1p3muexk5qmnmt4e4seze7rejw7njy0lytjkc4vsnez806mzyerg0sm0st8d, internal key Y odd, output key Y even
    PearlVector {
        path: "m/1",
        internal_key: "03ca5b5ebd6c9ef8506723d889c485f09e42bc232f6cdb2ed8f5004dc5d4c21a6f",
        output_key: "8ef9935a80dcf6bae6b0c8b3e1e64ef4e447fc8b95b156427911dfad88991a1f",
        sighash: "87ba307a7109f60e43e1294abaa51efa18bf6065445d34f8391757d22f490389",
    },
    // prl1p596zugvjpasq5lmjhe5fpdzdmydy6tvtf4dd96fgurv74a8pd5ms35wzh3, internal key Y even, output key Y odd
    PearlVector {
        path: "m/2",
        internal_key: "02caff9eb7e2fde68628b410d8027ab3fcb94f58d535210a3b844c9657a121c94b",
        output_key: "a1742e21920f600a7f72be6890b44dd91a4d2d8b4d5ad2e928e0d9eaf4e16d37",
        sighash: "a99020e92a750f1a500eeadabe9ade328baf509e95efaa6f0c198107e7f8a761",
    },
    // prl1paec4gwf8nnh4ehgvy24ph7t3avuw4gfc2hgnp03kfpv93en208cs38rar4, internal key Y even, output key Y even
    PearlVector {
        path: "m/3",
        internal_key: "0201f7cbef13d30bdae0f84303d4258d3320b2c201b5ce630beffb2c03c7235edf",
        output_key: "ee715439279cef5cdd0c22aa1bf971eb38eaa13855d130be36485858e66a79f1",
        sighash: "d84fb9377a3aec5cb88195036512eda13aae8c20dfad51daa51e0a630f61bef9",
    },
    // prl1pypax65zwf77wgtxchrgjh4cff5xuj97448lhgp60rjhcj8qnzjqsahdgt3, internal key Y odd, output key Y even
    PearlVector {
        path: "m/5",
        internal_key: "03b79c960f3abbb7255f9dc79c2edf157c28af12a60bd06ba4e9f8a15a54f46deb",
        output_key: "207a6d504e4fbce42cd8b8d12bd7094d0dc917d5a9ff74074f1caf891c131481",
        sighash: "835bdaf8c5d9998e2481dba4fc68f7f40be5974bb02ab52c0ff0424b6ec0d696",
    },
    // prl1ppwn9kkmun8rtv5yfaekqu7yew8msqsx63u3pxg2m0tun5recg83q7vvhvk, internal key Y odd, output key Y odd
    PearlVector {
        path: "m/6",
        internal_key: "03db4e2fcc53a26d7a28f07e37264d4392c8e408e0c16b90a9cbca15586bcaa5e3",
        output_key: "0ba65b5b7c99c6b65089ee6c0e789971f70040da8f2213215b7af93a0f3841e2",
        sighash: "0621cf87b6f195986fe53bc3ad76863b7fb97f4a90fe5b6e3fa6a685e6c86ca7",
    },
    // prl1pek50ds0rez8sx7kmpvq6v3e0kqffch7k4ys7ygmkn49w65uhvrhqlq2t84, internal key Y odd, output key Y odd
    PearlVector {
        path: "m/10",
        internal_key: "0362ddfc489ca1b34b548cdb763be575aadb80f32aa8332f3bd722c14a3893b732",
        output_key: "cda8f6c1e3c88f037adb0b01a6472fb0129c5fd6a921e223769d4aed539760ee",
        sighash: "c55be983971e926a58534b7ae1e6d430792caccf888095cb3645645ed2e60e01",
    },
    // prl1p5tk0mhly84z398l45vs3vdhpksvtm7nph70mhfvaw9sue02c38wqyqq7yc, internal key Y odd, output key Y even
    PearlVector {
        path: "m/44/1/0/0/7",
        internal_key: "033b7a59e4265a004a43ecb36c69ed20df5918d01912ab470fa6bd2719d05b4b7c",
        output_key: "a2ecfddfe43d45129ff5a3211636e1b418bdfa61bf9fbba59d7161ccbd5889dc",
        sighash: "251e2753fd377050d1e50a91f1220a4d0ab66991d4721f8e38bf8cc69f6d4a75",
    },
    // prl1p7f0w889hcsd6nwp3hq4gydve5mrphuvy48gx64guntj8rs6v39pqrkxnwz, internal key Y odd, output key Y even
    PearlVector {
        path: "m/86/0/0/1/3",
        internal_key: "03e6110e61e9783309b8ffb018ac3d5c469c62bb4dd2349b75ea089c26a54097a2",
        output_key: "f25ee39cb7c41ba9b831b82a823599a6c61bf184a9d06d551c9ae471c34c8942",
        sighash: "9b1926f73ab833b0fe5d82581daa9c427088be99c352c58731cf6b54da2f4e75",
    },
];

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N, "{s} is not {N} bytes");
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

/// Imports a known private key as 2-of-3 key shares.
fn import_key(private_key: &str, chain_code: &str) -> Vec<Keyshare<ProjectivePoint>> {
    let private_key =
        Option::<Scalar>::from(Scalar::from_repr(unhex::<32>(private_key).into())).unwrap();
    let mut rng = rand::thread_rng();
    let data = schnorr_split_private_key::<ProjectivePoint, _>(
        &private_key,
        2,
        3,
        Some(unhex(chain_code)),
        &mut rng,
    )
    .unwrap();
    let parties = setup_refresh(data, &mut rng).unwrap();
    let (parties, msgs): (Vec<_>, Vec<_>) = run_round(parties, ()).into_iter().unzip();
    let (parties, msgs): (Vec<_>, Vec<_>) = run_round(parties, msgs).into_iter().unzip();
    run_round(parties, msgs)
}

/// Runs the signing protocol with the parties of `quorum`, returning each party's signature.
fn sign(
    shares: &[Keyshare<ProjectivePoint>],
    quorum: &[usize],
    path: &str,
    sighash: [u8; 32],
) -> Vec<Signature> {
    let path: DerivationPath = path.parse().unwrap();
    let mut rng = rand::thread_rng();
    let parties: Vec<_> = quorum
        .iter()
        .map(|&i| {
            SignerParty::<_, ProjectivePoint>::new(
                Arc::new(shares[i].clone()),
                sighash,
                path.clone(),
                &mut rng,
            )
        })
        .collect();
    let (parties, msgs): (Vec<_>, Vec<_>) = run_round(parties, ()).into_iter().unzip();
    let (parties, msgs): (Vec<_>, Vec<_>) = run_round(parties, msgs).into_iter().unzip();
    let ready = run_round(parties, msgs);
    let (parties, partials): (Vec<_>, Vec<_>) = run_round(ready, ()).into_iter().unzip();
    let (signatures, _): (Vec<_>, Vec<_>) = run_round(parties, partials).into_iter().unzip();
    signatures
}

fn assert_all_quorums_sign(
    shares: &[Keyshare<ProjectivePoint>],
    path: &str,
    output_key: &str,
    sighash: &str,
) {
    let output_key = VerifyingKey::from_bytes(&unhex::<32>(output_key)).unwrap();
    let sighash = unhex::<32>(sighash);
    for quorum in QUORUMS {
        for signature in sign(shares, quorum, path, sighash) {
            assert!(
                output_key.verify_prehash(&sighash, &signature).is_ok(),
                "path {path}, quorum {quorum:?}: signature does not verify for the Pearl output key"
            );
        }
    }
}

/// The BIP-341 key-path vector, whose signing hash and output key Pearl computes unchanged.
/// It signs a SIGHASH_SINGLE hash, so the transaction witness carries the signature
/// followed by the hash type byte.
#[test]
fn bip341_key_path_vector() {
    const OUTPUT_KEY: &str = "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343";
    const SIGHASH: &str = "2514a6272f85cfa0f45eb907fcb0d121b808ed37c6ea160a5a9046ed5526d555";

    let shares = import_key(PRIVATE_KEY, CHAIN_CODE);
    assert_all_quorums_sign(&shares, "m", OUTPUT_KEY, SIGHASH);
}

#[test]
fn pearl_taproot_vectors() {
    let shares = import_key(PRIVATE_KEY, CHAIN_CODE);
    for vector in PEARL_VECTORS {
        let path: DerivationPath = vector.path.parse().unwrap();
        let (_, internal_key) = shares[0].derive_with_offset::<Legacy>(&path).unwrap();
        assert_eq!(
            internal_key.to_affine().to_encoded_point(true).as_bytes(),
            unhex::<33>(vector.internal_key),
            "path {}: derived key differs from the vector's internal key",
            vector.path
        );
        assert_all_quorums_sign(&shares, vector.path, vector.output_key, vector.sighash);
    }
}
