//! In-circuit Poseidon, matching [`zkr_core::poseidon::hash`] exactly.

use ark_crypto_primitives::sponge::{
    constraints::CryptographicSpongeVar, poseidon::constraints::PoseidonSpongeVar,
};
use ark_r1cs_std::{fields::fp::FpVar, prelude::*};
use ark_relations::r1cs::{ConstraintSystemRef, SynthesisError};
use zkr_core::{
    poseidon::{self, Domain},
    Fr,
};

/// Hashes `inputs` under `domain`.
pub fn hash(
    cs: ConstraintSystemRef<Fr>,
    domain: Domain,
    inputs: &[FpVar<Fr>],
) -> Result<FpVar<Fr>, SynthesisError> {
    let mut sponge = PoseidonSpongeVar::new(cs, poseidon::config());
    sponge.state[0] = FpVar::constant(domain.tag());
    sponge.absorb(&inputs)?;
    Ok(sponge.squeeze_field_elements(1)?.remove(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;

    #[test]
    fn matches_native_hash() {
        for domain in [
            Domain::MerkleNode,
            Domain::AccountLeaf,
            Domain::TxMessage,
            Domain::SignatureChallenge,
        ] {
            for len in [2usize, 4, 5] {
                let cs = ConstraintSystem::<Fr>::new_ref();
                let values: Vec<Fr> = (0..len).map(|i| Fr::from(i as u64 + 3)).collect();
                let vars = values
                    .iter()
                    .map(|v| FpVar::new_witness(cs.clone(), || Ok(*v)))
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let out = hash(cs.clone(), domain, &vars).unwrap();
                assert_eq!(out.value().unwrap(), poseidon::hash(domain, &values));
                assert!(cs.is_satisfied().unwrap());
            }
        }
    }
}
