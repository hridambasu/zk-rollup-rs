//! Native primitives and the L2 state machine of the `zkr` zk-rollup.
//!
//! This crate contains everything that runs *outside* the circuit:
//!
//! * [`poseidon`] – the domain-separated Poseidon hash used everywhere,
//! * [`signature`] – Schnorr signatures over BabyJubJub,
//! * [`merkle`] – a sparse Merkle tree of accounts,
//! * [`state`] – the L2 state machine, which applies [`tx::Operation`]s and
//!   records the [`witness`] data the prover needs.
//!
//! The rules enforced by [`state::State`] mirror the constraints of the batch
//! circuit in `zkr-circuits` one-to-one.

pub mod account;
pub mod error;
pub mod merkle;
pub mod params;
pub mod poseidon;
pub mod signature;
pub mod state;
pub mod tx;
pub mod witness;

/// The BN254 scalar field: the native field of the circuit and the base field
/// of BabyJubJub.
pub use ark_bn254::Fr;

pub use account::Account;
pub use error::StateError;
pub use signature::{PublicKey, SecretKey, Signature};
pub use state::State;
pub use tx::{Deposit, L1Address, OpKind, Operation, Transfer, Withdrawal};
pub use witness::{AccountWitness, BatchWitness, SlotWitness};
