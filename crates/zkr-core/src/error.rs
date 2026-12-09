//! Errors returned by the L2 state machine.

use crate::params::BATCH_SIZE;

/// Reasons an operation cannot be applied to the L2 state.
///
/// The state machine checks exactly the rules the circuit enforces, so an
/// operation rejected here could never be proven either.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StateError {
    /// The account index does not fit in the state tree.
    #[error("account index {0} is outside the state tree")]
    IndexOutOfRange(u64),
    /// The account has no owner yet.
    #[error("account {0} is not registered")]
    UnregisteredAccount(u32),
    /// A deposit names a public key that does not own the target account.
    #[error("deposit public key does not match the owner of account {0}")]
    PubkeyMismatch(u32),
    /// The public key cannot own an account.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// The signature does not verify against the sender's public key.
    #[error("invalid signature for account {0}")]
    InvalidSignature(u32),
    /// The transaction nonce is not the sender's current nonce.
    #[error("bad nonce for account {account}: expected {expected}, got {got}")]
    BadNonce {
        /// Sender account.
        account: u32,
        /// Sender's current nonce.
        expected: u64,
        /// Nonce in the transaction.
        got: u64,
    },
    /// The sender's nonce cannot be incremented further.
    #[error("nonce overflow for account {0}")]
    NonceOverflow(u32),
    /// The sender cannot cover the amount.
    #[error("insufficient balance in account {account}: balance {balance}, amount {amount}")]
    InsufficientBalance {
        /// Sender account.
        account: u32,
        /// Sender's balance.
        balance: u128,
        /// Amount requested.
        amount: u128,
    },
    /// Crediting the account would overflow its 128-bit balance.
    #[error("balance overflow in account {0}")]
    BalanceOverflow(u32),
    /// Too many operations for one batch.
    #[error("batch has {0} operations, the maximum is {BATCH_SIZE}")]
    BatchTooLarge(usize),
}
