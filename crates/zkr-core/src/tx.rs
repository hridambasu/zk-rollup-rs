//! Rollup operations and their public data encoding.

use std::{fmt, str::FromStr};

use ark_ff::PrimeField;

use crate::{
    poseidon::{self, Domain},
    signature::{PublicKey, SecretKey, Signature},
    Fr,
};

/// Operation type, the first public input of every batch slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum OpKind {
    /// Padding slot; leaves the state untouched.
    Noop = 0,
    /// Credits an L1 deposit to an L2 account, creating it if needed.
    Deposit = 1,
    /// Moves funds between two L2 accounts.
    Transfer = 2,
    /// Burns L2 funds and makes them claimable by an L1 address.
    Withdraw = 3,
}

impl OpKind {
    /// The kind as a field element.
    pub fn to_field(self) -> Fr {
        Fr::from(self as u64)
    }
}

/// A 20-byte Ethereum address.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct L1Address(pub [u8; 20]);

impl L1Address {
    /// The address as a field element (big-endian integer, < 2^160).
    pub fn to_field(&self) -> Fr {
        Fr::from_be_bytes_mod_order(&self.0)
    }
}

impl fmt::Debug for L1Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex_encode(&self.0))
    }
}

impl fmt::Display for L1Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl FromStr for L1Address {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex = s.strip_prefix("0x").unwrap_or(s);
        if hex.len() != 40 {
            return Err(format!("expected 40 hex characters, got {}", hex.len()));
        }
        let mut out = [0u8; 20];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
                .map_err(|e| format!("invalid hex: {e}"))?;
        }
        Ok(Self(out))
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A deposit made on L1 and queued in the rollup contract.
///
/// The account index is assigned by the contract, so deposits always land in
/// the account owned by `pubkey`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deposit {
    /// Target account index.
    pub account_index: u32,
    /// Owner of the target account.
    pub pubkey: PublicKey,
    /// Amount deposited.
    pub amount: u128,
}

/// An L2 transfer between two accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// Sender account index.
    pub from: u32,
    /// Recipient account index.
    pub to: u32,
    /// Amount transferred.
    pub amount: u128,
    /// Sender's current nonce.
    pub nonce: u64,
}

/// A withdrawal from L2 to an L1 address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    /// Sender account index.
    pub from: u32,
    /// L1 address that can claim the funds.
    pub recipient: L1Address,
    /// Amount withdrawn.
    pub amount: u128,
    /// Sender's current nonce.
    pub nonce: u64,
}

/// Hash signed by the sender of a transfer or withdrawal.
pub fn tx_message(kind: OpKind, from: u32, to: Fr, amount: u128, nonce: u64) -> Fr {
    poseidon::hash(
        Domain::TxMessage,
        &[
            kind.to_field(),
            Fr::from(from),
            to,
            Fr::from(amount),
            Fr::from(nonce),
        ],
    )
}

impl Transfer {
    /// The message the sender signs.
    pub fn message(&self) -> Fr {
        tx_message(
            OpKind::Transfer,
            self.from,
            Fr::from(self.to),
            self.amount,
            self.nonce,
        )
    }

    /// Signs the transfer.
    pub fn sign(self, sk: &SecretKey) -> Signed<Self> {
        Signed {
            signature: sk.sign(self.message()),
            tx: self,
        }
    }
}

impl Withdrawal {
    /// The message the sender signs.
    pub fn message(&self) -> Fr {
        tx_message(
            OpKind::Withdraw,
            self.from,
            self.recipient.to_field(),
            self.amount,
            self.nonce,
        )
    }

    /// Signs the withdrawal.
    pub fn sign(self, sk: &SecretKey) -> Signed<Self> {
        Signed {
            signature: sk.sign(self.message()),
            tx: self,
        }
    }
}

/// A transaction together with its sender's signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed<T> {
    /// The transaction.
    pub tx: T,
    /// Signature over the transaction message.
    pub signature: Signature,
}

/// A single operation in a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Padding.
    Noop,
    /// L1 → L2 deposit.
    Deposit(Deposit),
    /// L2 → L2 transfer.
    Transfer(Signed<Transfer>),
    /// L2 → L1 withdrawal.
    Withdraw(Signed<Withdrawal>),
}

impl Operation {
    /// The operation kind.
    pub fn kind(&self) -> OpKind {
        match self {
            Self::Noop => OpKind::Noop,
            Self::Deposit(_) => OpKind::Deposit,
            Self::Transfer(_) => OpKind::Transfer,
            Self::Withdraw(_) => OpKind::Withdraw,
        }
    }

    /// The data this operation publishes on L1.
    pub fn public_data(&self) -> SlotPublicData {
        match self {
            Self::Noop => SlotPublicData::noop(),
            Self::Deposit(d) => SlotPublicData {
                kind: OpKind::Deposit,
                a: Fr::from(d.account_index),
                b: d.pubkey.x,
                c: d.pubkey.y,
                amount: d.amount,
            },
            Self::Transfer(t) => SlotPublicData {
                kind: OpKind::Transfer,
                a: Fr::from(t.tx.from),
                b: Fr::from(t.tx.to),
                c: Fr::from(0u64),
                amount: t.tx.amount,
            },
            Self::Withdraw(w) => SlotPublicData {
                kind: OpKind::Withdraw,
                a: Fr::from(w.tx.from),
                b: w.tx.recipient.to_field(),
                c: Fr::from(0u64),
                amount: w.tx.amount,
            },
        }
    }
}

/// Public data published on L1 for every batch slot.
///
/// | kind       | `a`           | `b`            | `c`      | `amount` |
/// |------------|---------------|----------------|----------|----------|
/// | `Noop`     | 0             | 0              | 0        | 0        |
/// | `Deposit`  | account index | `pk.x`         | `pk.y`   | amount   |
/// | `Transfer` | from index    | to index       | 0        | amount   |
/// | `Withdraw` | from index    | L1 recipient   | 0        | amount   |
///
/// Publishing every state-changing field makes the L2 state reconstructible
/// from L1 calldata alone, which is what makes this a rollup rather than a
/// validium.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotPublicData {
    /// Operation kind.
    pub kind: OpKind,
    /// First operand (see table).
    pub a: Fr,
    /// Second operand (see table).
    pub b: Fr,
    /// Third operand (see table).
    pub c: Fr,
    /// Amount moved by the operation.
    pub amount: u128,
}

impl SlotPublicData {
    /// Public data of a padding slot.
    pub fn noop() -> Self {
        Self {
            kind: OpKind::Noop,
            a: Fr::from(0u64),
            b: Fr::from(0u64),
            c: Fr::from(0u64),
            amount: 0,
        }
    }

    /// The slot's public inputs in circuit order.
    pub fn to_field_elements(&self) -> [Fr; crate::params::PUBLIC_INPUTS_PER_SLOT] {
        [
            self.kind.to_field(),
            self.a,
            self.b,
            self.c,
            Fr::from(self.amount),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l1_address_round_trips() {
        let addr: L1Address = "0x00000000000000000000000000000000000000b0"
            .parse()
            .unwrap();
        assert_eq!(addr.to_field(), Fr::from(0xb0u64));
        assert_eq!(
            addr.to_string(),
            "0x00000000000000000000000000000000000000b0"
        );
        assert!("0x1234".parse::<L1Address>().is_err());
    }

    #[test]
    fn message_binds_every_field() {
        let base = Transfer {
            from: 1,
            to: 2,
            amount: 10,
            nonce: 0,
        };
        let variants = [
            Transfer { from: 3, ..base },
            Transfer { to: 3, ..base },
            Transfer { amount: 11, ..base },
            Transfer { nonce: 1, ..base },
        ];
        for v in variants {
            assert_ne!(v.message(), base.message());
        }
    }
}
