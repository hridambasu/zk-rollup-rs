//! Groth16 setup, proving and verification for the batch circuit.

use std::{
    fs::File,
    io::{BufReader, BufWriter},
    path::Path,
};

use ark_bn254::Bn254;
use ark_groth16::Groth16;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use ark_std::rand::{CryptoRng, RngCore};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use zkr_circuits::BatchCircuit;
use zkr_core::{BatchWitness, Fr};

use crate::ProverError;

/// A Groth16 proof over BN254.
pub type Proof = ark_groth16::Proof<Bn254>;
/// Groth16 proving key for the batch circuit.
pub type ProvingKey = ark_groth16::ProvingKey<Bn254>;
/// Groth16 verifying key for the batch circuit.
pub type VerifyingKey = ark_groth16::VerifyingKey<Bn254>;

/// Seed of the deterministic *development* setup.
///
/// The committed Solidity verifier and test fixtures are derived from this
/// seed so that they can be reproduced bit-for-bit. Anyone who knows the seed
/// knows the setup trapdoor and can forge proofs: never deploy keys from
/// [`Keys::dev`] to a network holding real value.
pub const DEV_SETUP_SEED: u64 = 0x7a6b_725f_6465_7631; // "zkr_dev1"

const PROVING_KEY_FILE: &str = "batch.pk";
const VERIFYING_KEY_FILE: &str = "batch.vk";

/// Proving and verifying keys for the batch circuit.
#[derive(Clone)]
pub struct Keys {
    /// Proving key, used by the sequencer.
    pub proving_key: ProvingKey,
    /// Verifying key, embedded in the Solidity verifier.
    pub verifying_key: VerifyingKey,
}

impl Keys {
    /// Runs a circuit-specific Groth16 setup with randomness from `rng`.
    ///
    /// A single-party setup is only as trustworthy as the party running it;
    /// production deployments need a multi-party ceremony.
    pub fn setup<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Self, ProverError> {
        let (proving_key, verifying_key) =
            Groth16::<Bn254>::circuit_specific_setup(BatchCircuit::blank(), rng)?;
        Ok(Self {
            proving_key,
            verifying_key,
        })
    }

    /// The reproducible development setup seeded with [`DEV_SETUP_SEED`].
    pub fn dev() -> Result<Self, ProverError> {
        Self::setup(&mut ChaCha20Rng::seed_from_u64(DEV_SETUP_SEED))
    }

    /// Writes `batch.pk` and `batch.vk` into `dir`.
    pub fn save(&self, dir: &Path) -> Result<(), ProverError> {
        std::fs::create_dir_all(dir)?;
        self.proving_key
            .serialize_uncompressed(BufWriter::new(File::create(dir.join(PROVING_KEY_FILE))?))?;
        self.verifying_key
            .serialize_uncompressed(BufWriter::new(File::create(dir.join(VERIFYING_KEY_FILE))?))?;
        Ok(())
    }

    /// Reads keys written by [`Keys::save`].
    ///
    /// The proving key is not re-validated (it is large and was produced
    /// locally); the verifying key is.
    pub fn load(dir: &Path) -> Result<Self, ProverError> {
        let proving_key = ProvingKey::deserialize_uncompressed_unchecked(BufReader::new(
            File::open(dir.join(PROVING_KEY_FILE))?,
        ))?;
        let verifying_key = VerifyingKey::deserialize_uncompressed(BufReader::new(File::open(
            dir.join(VERIFYING_KEY_FILE),
        )?))?;
        Ok(Self {
            proving_key,
            verifying_key,
        })
    }

    /// Proves a batch and checks the proof before returning it.
    ///
    /// Groth16 happily produces a "proof" for an unsatisfied witness that then
    /// fails verification; checking here turns that into an error at the
    /// source.
    pub fn prove<R: RngCore + CryptoRng>(
        &self,
        witness: &BatchWitness,
        rng: &mut R,
    ) -> Result<Proof, ProverError> {
        let circuit = BatchCircuit::new(witness.clone());
        let proof = Groth16::<Bn254>::prove(&self.proving_key, circuit, rng)?;
        if !verify(&self.verifying_key, &witness.public_inputs(), &proof)? {
            return Err(ProverError::InvalidWitness);
        }
        Ok(proof)
    }
}

/// Verifies a batch proof against its public inputs.
pub fn verify(vk: &VerifyingKey, public_inputs: &[Fr], proof: &Proof) -> Result<bool, ProverError> {
    Ok(Groth16::<Bn254>::verify(vk, public_inputs, proof)?)
}
