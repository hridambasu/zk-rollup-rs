//! Protocol parameters shared by the native state machine, the circuit and
//! the on-chain contracts.
//!
//! Changing any of these values changes the circuit, which means the proving
//! key, the Solidity verifier and the test fixtures must be regenerated with
//! `zkr generate`.

/// Depth of the account sparse Merkle tree. The rollup supports
/// `2^TREE_DEPTH` accounts.
pub const TREE_DEPTH: usize = 16;

/// Maximum number of accounts the state tree can hold.
pub const MAX_ACCOUNTS: u64 = 1 << TREE_DEPTH;

/// Number of operation slots in a single proven batch. Batches with fewer
/// operations are padded with no-ops.
pub const BATCH_SIZE: usize = 4;

/// Balances and amounts are range-checked to this many bits inside the circuit.
pub const BALANCE_BITS: usize = 128;

/// Withdrawal recipients are Ethereum addresses (160 bits).
pub const ADDRESS_BITS: usize = 160;

/// Number of public inputs each operation slot exposes:
/// `(kind, a, b, c, amount)`. See [`crate::tx::SlotPublicData`].
pub const PUBLIC_INPUTS_PER_SLOT: usize = 5;

/// Total number of public inputs of the batch circuit:
/// `old_root`, `new_root` and the public data of every slot.
pub const NUM_PUBLIC_INPUTS: usize = 2 + PUBLIC_INPUTS_PER_SLOT * BATCH_SIZE;
