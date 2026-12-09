//! In-circuit representation of an account leaf.

use ark_r1cs_std::{fields::fp::FpVar, prelude::*};
use ark_relations::r1cs::{ConstraintSystemRef, SynthesisError};
use zkr_core::{poseidon::Domain, Account, Fr};

use super::poseidon;

/// The four fields of an account leaf.
#[derive(Clone, Debug)]
pub struct AccountVar {
    /// Owner public key, x-coordinate.
    pub pk_x: FpVar<Fr>,
    /// Owner public key, y-coordinate.
    pub pk_y: FpVar<Fr>,
    /// Balance.
    pub balance: FpVar<Fr>,
    /// Nonce.
    pub nonce: FpVar<Fr>,
}

impl AccountVar {
    /// Allocates an account as private witnesses.
    ///
    /// No range checks are needed here: the leaf is bound to the state root,
    /// and every balance ever written to the tree was range-checked by the
    /// circuit that wrote it.
    pub fn new_witness(
        cs: ConstraintSystemRef<Fr>,
        account: &Account,
    ) -> Result<Self, SynthesisError> {
        Ok(Self {
            pk_x: FpVar::new_witness(cs.clone(), || Ok(account.pubkey.x))?,
            pk_y: FpVar::new_witness(cs.clone(), || Ok(account.pubkey.y))?,
            balance: FpVar::new_witness(cs.clone(), || Ok(Fr::from(account.balance)))?,
            nonce: FpVar::new_witness(cs, || Ok(Fr::from(account.nonce)))?,
        })
    }

    /// Leaf hash, matching [`Account::hash`].
    pub fn hash(&self, cs: ConstraintSystemRef<Fr>) -> Result<FpVar<Fr>, SynthesisError> {
        poseidon::hash(
            cs,
            Domain::AccountLeaf,
            &[
                self.pk_x.clone(),
                self.pk_y.clone(),
                self.balance.clone(),
                self.nonce.clone(),
            ],
        )
    }
}
