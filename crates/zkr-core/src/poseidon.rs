//! Poseidon hash over the BN254 scalar field.
//!
//! Every hash in the protocol (Merkle nodes, account leaves, transaction
//! messages and signature challenges) is a Poseidon sponge with width 3
//! (rate 2, capacity 1), `x^5` S-boxes, 8 full rounds and 57 partial rounds.
//! Round constants and the MDS matrix are derived with the Grain LFSR from the
//! Poseidon paper.
//!
//! Hashes are domain separated by writing a [`Domain`] tag into the capacity
//! element before absorbing, so a Merkle node can never be confused with an
//! account leaf or a signature challenge, at no extra constraint cost.

use std::sync::OnceLock;

use ark_crypto_primitives::sponge::{
    poseidon::{find_poseidon_ark_and_mds, PoseidonConfig, PoseidonSponge},
    CryptographicSponge,
};
use ark_ff::PrimeField;

use crate::Fr;

/// Number of full S-box rounds.
pub const FULL_ROUNDS: usize = 8;
/// Number of partial S-box rounds.
pub const PARTIAL_ROUNDS: usize = 57;
/// S-box exponent.
pub const ALPHA: u64 = 5;
/// Sponge rate (field elements absorbed per permutation).
pub const RATE: usize = 2;
/// Sponge capacity.
pub const CAPACITY: usize = 1;

/// Domain tags written into the sponge capacity element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Domain {
    /// Internal node of the account Merkle tree: `H(left, right)`.
    MerkleNode = 1,
    /// Account leaf: `H(pk.x, pk.y, balance, nonce)`.
    AccountLeaf = 2,
    /// Signed transaction message: `H(kind, from, to, amount, nonce)`.
    TxMessage = 3,
    /// Schnorr challenge: `H(R.x, R.y, pk.x, pk.y, message)`.
    SignatureChallenge = 4,
}

impl Domain {
    /// The tag as a field element.
    pub fn tag(self) -> Fr {
        Fr::from(self as u64)
    }
}

/// The Poseidon parameters used throughout the protocol.
pub fn config() -> &'static PoseidonConfig<Fr> {
    static CONFIG: OnceLock<PoseidonConfig<Fr>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let (ark, mds) = find_poseidon_ark_and_mds::<Fr>(
            u64::from(Fr::MODULUS_BIT_SIZE),
            RATE,
            FULL_ROUNDS as u64,
            PARTIAL_ROUNDS as u64,
            0,
        );
        PoseidonConfig::new(FULL_ROUNDS, PARTIAL_ROUNDS, ALPHA, mds, ark, RATE, CAPACITY)
    })
}

/// Hashes `inputs` under the given domain and returns a single field element.
pub fn hash(domain: Domain, inputs: &[Fr]) -> Fr {
    let mut sponge = PoseidonSponge::new(config());
    sponge.state[0] = domain.tag();
    sponge.absorb(&inputs);
    sponge.squeeze_field_elements::<Fr>(1)[0]
}

/// Two-to-one hash used for Merkle tree nodes.
pub fn hash_node(left: Fr, right: Fr) -> Fr {
    hash(Domain::MerkleNode, &[left, right])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_deterministic() {
        let a = hash(Domain::MerkleNode, &[Fr::from(1u64), Fr::from(2u64)]);
        let b = hash(Domain::MerkleNode, &[Fr::from(1u64), Fr::from(2u64)]);
        assert_eq!(a, b);
    }

    #[test]
    fn domains_are_separated() {
        let inputs = [Fr::from(7u64), Fr::from(9u64)];
        let node = hash(Domain::MerkleNode, &inputs);
        let leaf = hash(Domain::AccountLeaf, &inputs);
        let msg = hash(Domain::TxMessage, &inputs);
        assert_ne!(node, leaf);
        assert_ne!(node, msg);
        assert_ne!(leaf, msg);
    }

    #[test]
    fn input_order_matters() {
        let a = hash_node(Fr::from(1u64), Fr::from(2u64));
        let b = hash_node(Fr::from(2u64), Fr::from(1u64));
        assert_ne!(a, b);
    }
}
