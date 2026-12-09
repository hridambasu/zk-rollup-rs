//! Merkle path verification.

use ark_r1cs_std::{fields::fp::FpVar, prelude::*};
use ark_relations::r1cs::{ConstraintSystemRef, SynthesisError};
use zkr_core::{merkle::MerklePath, poseidon::Domain, Fr};

use super::poseidon;

/// A Merkle authentication path allocated as private witnesses.
#[derive(Clone, Debug)]
pub struct MerklePathVar {
    /// Little-endian bits of the leaf index.
    pub index_bits: Vec<Boolean<Fr>>,
    /// Sibling hashes from the leaf level upwards.
    pub siblings: Vec<FpVar<Fr>>,
}

impl MerklePathVar {
    /// Allocates the index bits and siblings of `path`.
    pub fn new_witness(
        cs: ConstraintSystemRef<Fr>,
        path: &MerklePath,
    ) -> Result<Self, SynthesisError> {
        let index_bits = path
            .index_bits()
            .into_iter()
            .map(|bit| Boolean::new_witness(cs.clone(), || Ok(bit)))
            .collect::<Result<Vec<_>, _>>()?;
        let siblings = path
            .siblings
            .iter()
            .map(|sibling| FpVar::new_witness(cs.clone(), || Ok(*sibling)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            index_bits,
            siblings,
        })
    }

    /// The leaf index as a field element (`< 2^depth` by construction).
    pub fn index(&self) -> Result<FpVar<Fr>, SynthesisError> {
        Boolean::le_bits_to_fp(&self.index_bits)
    }

    /// Root reached by placing `leaf` at this path.
    pub fn root(
        &self,
        cs: ConstraintSystemRef<Fr>,
        leaf: &FpVar<Fr>,
    ) -> Result<FpVar<Fr>, SynthesisError> {
        compute_root(cs, leaf, &self.index_bits, &self.siblings)
    }
}

/// Computes the root reached by hashing `leaf` up the tree along `siblings`.
///
/// `index_bits[i]` (little-endian) is `true` when the running node is the
/// right child at level `i`.
pub fn compute_root(
    cs: ConstraintSystemRef<Fr>,
    leaf: &FpVar<Fr>,
    index_bits: &[Boolean<Fr>],
    siblings: &[FpVar<Fr>],
) -> Result<FpVar<Fr>, SynthesisError> {
    assert_eq!(index_bits.len(), siblings.len(), "path length mismatch");
    let mut node = leaf.clone();
    for (is_right, sibling) in index_bits.iter().zip(siblings) {
        let left = is_right.select(sibling, &node)?;
        // `left + right == node + sibling`, which saves a second selection.
        let right = &node + sibling - &left;
        node = poseidon::hash(cs.clone(), Domain::MerkleNode, &[left, right])?;
    }
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;
    use zkr_core::merkle::SparseMerkleTree;

    #[test]
    fn matches_native_tree() {
        let mut tree = SparseMerkleTree::new(6);
        tree.set(5, Fr::from(55u64));
        tree.set(42, Fr::from(4242u64));

        for (index, leaf) in [(5u64, 55u64), (42, 4242)] {
            let cs = ConstraintSystem::<Fr>::new_ref();
            let path = MerklePathVar::new_witness(cs.clone(), &tree.path(index)).unwrap();
            let leaf = FpVar::new_witness(cs.clone(), || Ok(Fr::from(leaf))).unwrap();
            let root = path.root(cs.clone(), &leaf).unwrap();
            assert_eq!(root.value().unwrap(), tree.root());
            assert_eq!(path.index().unwrap().value().unwrap(), Fr::from(index));
            assert!(cs.is_satisfied().unwrap());
        }
    }
}
