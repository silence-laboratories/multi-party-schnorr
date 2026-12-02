// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

mod dlog_proof;
mod math;
mod soft_derive;

pub use soft_derive::{Bip32Public, ChildHmacData, Legacy, SoftDeriveChildHmac};

/// Utility functions
pub mod utils;

#[cfg(feature = "redpallas")]
pub mod redpallas;

pub use dlog_proof::*;

#[cfg(feature = "vrf")]
pub use sl_mpc_vrf::{
    dh_tuple::{
        dh_tuple_transcript, DhTuplePoints, DhTupleProof, DH_TUPLE_CHALLENGE_LABEL,
        DH_TUPLE_TRANSCRIPT_LABEL,
    },
    transcript::Sha256Transcript,
};

pub use math::*;

pub mod traits {
    #[cfg(feature = "taproot")]
    use crypto_bigint::U512;

    #[cfg(any(feature = "eddsa", feature = "taproot"))]
    use crypto_bigint::U256;

    use crypto_bigint::subtle::{ConstantTimeEq, CtOption};

    #[cfg(feature = "eddsa")]
    use crypto_bigint::Encoding;

    use elliptic_curve::{group::GroupEncoding, Group};

    #[cfg(feature = "taproot")]
    use elliptic_curve::ops::Reduce;

    pub trait InitRound {
        type OutputMessage;
        type Next: Round;
        type Error;

        fn init(self) -> Result<(Self::Next, Self::OutputMessage), Self::Error>;
    }

    /// Trait that defines a state transition for any round based protocol.
    pub trait Round {
        /// Output of the state transition.
        type Output;

        /// Type of input messages
        type InputMessage;

        /// Input of the state transition, such as `Vec<InputMessage>`.
        type Input;

        type Error;

        /// Transition to the next state.
        fn process(self, messages: Self::Input) -> Result<Self::Output, Self::Error>;
    }

    pub trait RoundSize {
        fn message_count(&self) -> usize;
    }

    /// Check that a point received from a peer lies in the prime-order
    /// subgroup (AUDIT-006).
    ///
    /// `EdwardsPoint` (Ed25519, cofactor 8) accepts points with a component
    /// in the order-8 torsion subgroup; `is_valid_public_point` rejects
    /// them. The other groups used here (`secp256k1`, Pallas) are prime
    /// order, so every point is trivially valid.
    pub trait ValidPoint {
        fn is_valid_public_point(&self) -> bool;
    }

    #[cfg(feature = "eddsa")]
    impl ValidPoint for curve25519_dalek::EdwardsPoint {
        fn is_valid_public_point(&self) -> bool {
            self.is_torsion_free()
        }
    }

    #[cfg(feature = "taproot")]
    impl ValidPoint for k256::ProjectivePoint {
        fn is_valid_public_point(&self) -> bool {
            true
        }
    }

    /// `RistrettoPoint` is the prime-order quotient of the Edwards curve:
    /// every point is already prime-order by construction.
    #[cfg(feature = "vrf")]
    impl ValidPoint for curve25519_dalek::RistrettoPoint {
        fn is_valid_public_point(&self) -> bool {
            true
        }
    }

    #[cfg(feature = "redpallas")]
    impl ValidPoint for crate::common::redpallas::RedPallasPoint {
        fn is_valid_public_point(&self) -> bool {
            true
        }
    }

    pub trait GroupElem: Group + GroupEncoding + ConstantTimeEq + ValidPoint {}

    impl<G> GroupElem for G
    where
        G: Group + GroupEncoding + ConstantTimeEq + ValidPoint,
        G::Scalar: ScalarReduce<[u8; 32]>,
    {
    }

    /// Reduce (little endian) bytes to a scalar.
    pub trait ScalarReduce<T> {
        fn reduce_from_bytes(bytes: &T) -> Self;
    }

    /// Trait that signifies that the Group supports BIP32 derivation and can parse the I_L bytes
    /// into a valid scalar offset, while performing the less than group order check.
    /// I_L bytes are the left most 32 bytes of the HMAC-SHA512 output.
    pub trait BIP32Derive {
        /// Given the I_L bytes perform the less than group order check and returns a valid scalar.
        /// Arguments:
        /// - `bytes`: I_L bytes (32 bytes)
        ///
        /// Returns a valid scalar after parsing the I_L bytes.
        fn parse_offset(bytes: [u8; 32]) -> CtOption<Self>
        where
            Self: Sized;
    }

    #[cfg(feature = "eddsa")]
    impl BIP32Derive for curve25519_dalek::Scalar {
        fn parse_offset(bytes: [u8; 32]) -> CtOption<Self> {
            let mut z_l = [0u8; 32];
            // NOTE: Follwing BIP32-Ed25519 spec for parsing I_L bytes.
            z_l[0..28].copy_from_slice(&bytes[..28]);
            let mut z_l = U256::from_le_slice(&z_l);
            z_l = z_l.shl(3);
            Self::from_canonical_bytes(z_l.to_le_bytes())
        }
    }

    #[cfg(feature = "taproot")]
    impl BIP32Derive for k256::Scalar {
        fn parse_offset(bytes: [u8; 32]) -> CtOption<k256::Scalar> {
            use ff::PrimeField;
            Self::from_repr(bytes.into())
        }
    }

    #[cfg(feature = "redpallas")]
    impl BIP32Derive for pasta_curves::Fq {
        fn parse_offset(bytes: [u8; 32]) -> CtOption<pasta_curves::Fq> {
            use ff::FromUniformBytes;
            let mut wide = [0u8; 64];
            wide[..32].copy_from_slice(&bytes);
            CtOption::new(
                <pasta_curves::Fq as FromUniformBytes<64>>::from_uniform_bytes(&wide),
                1.into(),
            )
        }
    }

    #[cfg(feature = "eddsa")]
    impl ScalarReduce<[u8; 32]> for curve25519_dalek::Scalar {
        fn reduce_from_bytes(bytes: &[u8; 32]) -> Self {
            Self::from_bytes_mod_order(*bytes)
        }
    }

    #[cfg(feature = "eddsa")]
    impl ScalarReduce<[u8; 64]> for curve25519_dalek::Scalar {
        fn reduce_from_bytes(bytes: &[u8; 64]) -> Self {
            Self::from_bytes_mod_order_wide(bytes)
        }
    }

    #[cfg(feature = "taproot")]
    impl ScalarReduce<[u8; 32]> for k256::Scalar {
        fn reduce_from_bytes(bytes: &[u8; 32]) -> Self {
            Reduce::<U256>::reduce(U256::from_be_slice(bytes))
        }
    }

    #[cfg(feature = "taproot")]
    impl ScalarReduce<[u8; 64]> for k256::Scalar {
        fn reduce_from_bytes(bytes: &[u8; 64]) -> Self {
            Reduce::<U512>::reduce(U512::from_be_slice(bytes))
        }
    }
}

#[cfg(not(feature = "serde"))]
pub mod ser {
    pub trait Serializable {}
    impl<T> Serializable for T {}
}

#[cfg(feature = "serde")]
pub mod ser {
    pub trait Serializable: serde::Serialize + serde::de::DeserializeOwned {}
    impl<T: serde::Serialize + serde::de::DeserializeOwned> Serializable for T {}
}

#[cfg(all(test, feature = "eddsa"))]
mod valid_point_tests {
    use curve25519_dalek::constants::EIGHT_TORSION;
    use curve25519_dalek::{EdwardsPoint, Scalar};
    use elliptic_curve::Group;
    use rand::thread_rng;

    use super::traits::ValidPoint;

    #[test]
    fn valid_point_accepts_prime_order_subgroup() {
        let mut rng = thread_rng();
        let p = EdwardsPoint::mul_base(&Scalar::random(&mut rng));
        assert!(p.is_valid_public_point());
        assert!(EdwardsPoint::identity().is_valid_public_point());
    }

    #[test]
    fn valid_point_rejects_mixed_order() {
        let mut rng = thread_rng();
        let t = EIGHT_TORSION[1];
        assert!(!t.is_valid_public_point());
        let mixed = EdwardsPoint::mul_base(&Scalar::random(&mut rng)) + t;
        assert!(!mixed.is_valid_public_point());
    }
}
