//! Groth16 proving for the `zkr` batch circuit, plus the Solidity artifacts
//! needed to verify those proofs on Ethereum.
//!
//! ```no_run
//! use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
//! use zkr_core::State;
//! use zkr_prover::{verify, Keys};
//!
//! let keys = Keys::dev()?;
//! let mut state = State::new();
//! let batch = state.apply_batch(&[])?;
//! let proof = keys.prove(&batch, &mut ChaCha20Rng::seed_from_u64(42))?;
//! assert!(verify(&keys.verifying_key, &batch.public_inputs(), &proof)?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod groth16;
pub mod solidity;

pub use groth16::{verify, Keys, Proof, ProvingKey, VerifyingKey, DEV_SETUP_SEED};

/// Errors raised while setting up, proving or (de)serialising keys.
#[derive(Debug, thiserror::Error)]
pub enum ProverError {
    /// Constraint synthesis failed.
    #[error("constraint synthesis failed: {0}")]
    Synthesis(#[from] ark_relations::r1cs::SynthesisError),
    /// The witness does not satisfy the circuit.
    #[error("the batch witness does not satisfy the circuit")]
    InvalidWitness,
    /// Key (de)serialisation failed.
    #[error("key serialization failed: {0}")]
    Serialization(#[from] ark_serialize::SerializationError),
    /// Reading or writing key files failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
