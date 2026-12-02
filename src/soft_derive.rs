// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

//! BIP32 soft derivation party (stays in the main crate: needs [`crate::keygen::Keyshare`]).

use alloc::sync::Arc;
use core::marker::PhantomData;
use core::str::FromStr;

use crypto_bigint::subtle::ConstantTimeEq;
use derivation_path::DerivationPath;
use thiserror::Error;

use crate::{
    common::{
        traits::{BIP32Derive, GroupElem, Round, ScalarReduce},
        Legacy, SoftDeriveChildHmac,
    },
    keygen::Keyshare,
};

#[derive(Error, Debug)]
pub enum DeriveError {
    #[error("Invalid party ids on messages list")]
    /// Error in derivation
    DerivationError,
    #[error("Invalid derivation path")]
    /// The derivation path string could not be parsed
    InvalidDerivationPath,
}

pub struct DeriveParty<G, F = Legacy>
where
    G: GroupElem,
{
    pub(crate) keyshare: Arc<Keyshare<G>>,
    pub derivation_path: DerivationPath,
    _format: PhantomData<F>,
}

impl<G, F> DeriveParty<G, F>
where
    G: GroupElem,
{
    /// Create a derive party.
    ///
    /// # Panics
    ///
    /// Panics if `derivation_path` does not parse. Use [`Self::try_new`] for
    /// untrusted input.
    pub fn new(keyshare: Arc<Keyshare<G>>, derivation_path: &str) -> Self {
        Self::try_new(keyshare, derivation_path).expect("invalid derivation path")
    }

    /// Fallible variant of [`Self::new`]: returns
    /// [`DeriveError::InvalidDerivationPath`] instead of panicking.
    pub fn try_new(keyshare: Arc<Keyshare<G>>, derivation_path: &str) -> Result<Self, DeriveError> {
        Ok(Self {
            keyshare,
            derivation_path: DerivationPath::from_str(derivation_path)
                .map_err(|_| DeriveError::InvalidDerivationPath)?,
            _format: PhantomData,
        })
    }
}

impl<G, F> Round for DeriveParty<G, F>
where
    G: ConstantTimeEq + GroupElem,
    G::Scalar: ScalarReduce<[u8; 32]> + BIP32Derive,
    F: SoftDeriveChildHmac<G>,
{
    type InputMessage = ();
    type Input = ();
    type Error = DeriveError;
    type Output = G;

    fn process(self, _: ()) -> Result<Self::Output, Self::Error> {
        let (_additive_offset, derived_public_key) = self
            .keyshare
            .derive_with_offset::<F>(&self.derivation_path)
            .map_err(|_| DeriveError::DerivationError)?;

        Ok(derived_public_key)
    }
}

#[cfg(test)]
mod test {
    use alloc::vec::Vec;

    use super::*;

    use crate::common::{utils::support::run_keygen, Legacy};

    use rand::prelude::SliceRandom;

    fn run_round_no_serde<I, R, O, E>(actors: Vec<R>, msgs: I) -> Vec<O>
    where
        R: Round<Input = I, Output = O, Error = E>,
        I: Clone,
        E: core::fmt::Debug,
    {
        actors
            .into_iter()
            .map(|actor| actor.process(msgs.clone()).unwrap())
            .collect()
    }

    pub fn run_derivation<G, F>(
        shares: &[crate::keygen::Keyshare<G>],
        derivation_path: &str,
    ) -> Vec<G>
    where
        G: GroupElem + ConstantTimeEq,
        G::Scalar: ScalarReduce<[u8; 32]> + BIP32Derive,
        F: SoftDeriveChildHmac<G>,
    {
        let parties = shares
            .iter()
            .map(|keyshare| DeriveParty::<G, F>::new(keyshare.clone().into(), derivation_path))
            .collect::<Vec<_>>();

        run_round_no_serde(parties, ())
    }

    #[cfg(feature = "eddsa")]
    #[test]
    fn eddsa_derive_2_2() {
        use curve25519_dalek::EdwardsPoint;

        let shares = run_keygen::<2, 2, EdwardsPoint>();
        let subset: Vec<_> = shares
            .choose_multiple(&mut rand::thread_rng(), 2)
            .cloned()
            .collect();
        let s = run_derivation::<EdwardsPoint, Legacy>(&subset, "m/0");
        std::println!("{:?}", s[0].compress().to_bytes());
    }

    #[cfg(feature = "taproot")]
    #[test]
    fn taproot_derive_2_2() {
        use crate::common::Legacy;

        let shares = run_keygen::<2, 2, k256::ProjectivePoint>();
        let subset: Vec<_> = shares
            .choose_multiple(&mut rand::thread_rng(), 2)
            .cloned()
            .collect();
        let _ = run_derivation::<k256::ProjectivePoint, Legacy>(&subset, "m/0");
    }

    #[cfg(feature = "eddsa")]
    #[test]
    fn try_new_rejects_bad_paths_without_panicking() {
        use alloc::sync::Arc;
        use curve25519_dalek::EdwardsPoint;

        let shares = run_keygen::<2, 2, EdwardsPoint>();
        let ks = Arc::new(shares[0].clone());

        assert!(matches!(
            DeriveParty::<EdwardsPoint, Legacy>::try_new(ks.clone(), "not a path"),
            Err(DeriveError::InvalidDerivationPath)
        ));

        // hardened component parses, but cannot be applied to a public key
        let party = DeriveParty::<EdwardsPoint, Legacy>::try_new(ks.clone(), "m/0'").unwrap();
        assert!(matches!(
            party.process(()),
            Err(DeriveError::DerivationError)
        ));

        assert!(DeriveParty::<EdwardsPoint, Legacy>::try_new(ks, "m/0").is_ok());
    }
}
