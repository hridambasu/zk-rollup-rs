//! R1CS circuits of the `zkr` zk-rollup, written with arkworks.
//!
//! * [`gadgets`] – Poseidon, Merkle paths, account leaves and BabyJubJub
//!   Schnorr verification as constraint gadgets,
//! * [`batch::BatchCircuit`] – the circuit proving one batch of operations.

pub mod batch;
pub mod gadgets;

use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, SynthesisError};
use zkr_core::Fr;

pub use batch::BatchCircuit;

/// Size of the batch circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitStats {
    /// Number of R1CS constraints.
    pub constraints: usize,
    /// Number of public inputs (excluding the constant `1`).
    pub public_inputs: usize,
    /// Number of private witness variables.
    pub witnesses: usize,
}

/// Synthesizes the blank batch circuit and reports its size.
pub fn circuit_stats() -> Result<CircuitStats, SynthesisError> {
    let cs = ConstraintSystem::<Fr>::new_ref();
    BatchCircuit::blank().generate_constraints(cs.clone())?;
    cs.finalize();
    Ok(CircuitStats {
        constraints: cs.num_constraints(),
        public_inputs: cs.num_instance_variables() - 1,
        witnesses: cs.num_witness_variables(),
    })
}
