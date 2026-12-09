//! L2 accounts, the leaves of the state tree.

use crate::{
    poseidon::{self, Domain},
    signature::PublicKey,
    Fr,
};

/// An L2 account.
///
/// Accounts live at fixed indices of the state tree. An index is assigned by
/// the L1 contract the first time a public key deposits, and the account is
/// created in L2 state when that deposit is processed by a batch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Account {
    /// Owner's BabyJubJub public key; [`PublicKey::EMPTY`] for unused slots.
    pub pubkey: PublicKey,
    /// Token balance in the smallest unit of the bridged ERC-20.
    pub balance: u128,
    /// Number of signed operations (transfers and withdrawals) sent so far.
    pub nonce: u64,
}

impl Account {
    /// A fresh account owned by `pubkey` with zero balance.
    pub fn new(pubkey: PublicKey) -> Self {
        Self {
            pubkey,
            balance: 0,
            nonce: 0,
        }
    }

    /// `true` once the slot has an owner.
    ///
    /// Valid public keys always have a non-zero x-coordinate (the L1
    /// contract enforces this), so `x != 0` identifies registered slots.
    pub fn is_registered(&self) -> bool {
        self.pubkey.x != Fr::from(0u64)
    }

    /// Leaf hash `Poseidon(pk.x, pk.y, balance, nonce)`.
    pub fn hash(&self) -> Fr {
        poseidon::hash(
            Domain::AccountLeaf,
            &[
                self.pubkey.x,
                self.pubkey.y,
                Fr::from(self.balance),
                Fr::from(self.nonce),
            ],
        )
    }
}
