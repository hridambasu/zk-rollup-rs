//! Fixed-depth sparse Merkle tree with Poseidon nodes.
//!
//! Only nodes that differ from the default (empty) subtree are stored, so a
//! depth-16 tree with a handful of accounts costs a few kilobytes.

use std::collections::HashMap;

use crate::{account::Account, poseidon::hash_node, Fr};

/// An authentication path from a leaf to the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerklePath {
    /// Leaf index. Bit `i` of the index selects whether the running hash is
    /// the right (`1`) or left (`0`) child at level `i`.
    pub index: u64,
    /// Sibling hashes, from the leaf level up to (excluding) the root.
    pub siblings: Vec<Fr>,
}

impl MerklePath {
    /// Recomputes the root obtained by placing `leaf` at this path.
    pub fn compute_root(&self, leaf: Fr) -> Fr {
        self.siblings
            .iter()
            .enumerate()
            .fold(leaf, |node, (level, sibling)| {
                if (self.index >> level) & 1 == 1 {
                    hash_node(*sibling, node)
                } else {
                    hash_node(node, *sibling)
                }
            })
    }

    /// Little-endian bits of the leaf index, one per tree level.
    pub fn index_bits(&self) -> Vec<bool> {
        (0..self.siblings.len())
            .map(|level| (self.index >> level) & 1 == 1)
            .collect()
    }
}

/// Sparse Merkle tree of fixed depth.
#[derive(Clone, Debug)]
pub struct SparseMerkleTree {
    depth: usize,
    /// Non-default nodes keyed by `(level, index)`; level 0 holds the leaves.
    nodes: HashMap<(usize, u64), Fr>,
    /// `defaults[level]` is the root of an empty subtree of height `level`.
    defaults: Vec<Fr>,
}

impl SparseMerkleTree {
    /// Creates an empty tree whose leaves are all `Account::default().hash()`.
    pub fn new(depth: usize) -> Self {
        assert!(depth > 0 && depth < 64, "unsupported tree depth {depth}");
        let mut defaults = Vec::with_capacity(depth + 1);
        defaults.push(Account::default().hash());
        for level in 0..depth {
            let child = defaults[level];
            defaults.push(hash_node(child, child));
        }
        Self {
            depth,
            nodes: HashMap::new(),
            defaults,
        }
    }

    /// Tree depth.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Number of leaves.
    pub fn capacity(&self) -> u64 {
        1 << self.depth
    }

    /// The current root.
    pub fn root(&self) -> Fr {
        self.node(self.depth, 0)
    }

    /// The root of an empty tree of the given depth.
    pub fn empty_root(depth: usize) -> Fr {
        Self::new(depth).root()
    }

    /// The leaf hash at `index`.
    pub fn leaf(&self, index: u64) -> Fr {
        self.node(0, index)
    }

    /// Replaces the leaf at `index` and recomputes the path to the root.
    pub fn set(&mut self, index: u64, leaf: Fr) {
        assert!(index < self.capacity(), "leaf index {index} out of range");
        self.put(0, index, leaf);
        let mut node = leaf;
        let mut idx = index;
        for level in 0..self.depth {
            let sibling = self.node(level, idx ^ 1);
            node = if idx & 1 == 1 {
                hash_node(sibling, node)
            } else {
                hash_node(node, sibling)
            };
            idx >>= 1;
            self.put(level + 1, idx, node);
        }
    }

    /// Authentication path for the leaf at `index`.
    pub fn path(&self, index: u64) -> MerklePath {
        assert!(index < self.capacity(), "leaf index {index} out of range");
        let siblings = (0..self.depth)
            .map(|level| self.node(level, (index >> level) ^ 1))
            .collect();
        MerklePath { index, siblings }
    }

    fn node(&self, level: usize, index: u64) -> Fr {
        self.nodes
            .get(&(level, index))
            .copied()
            .unwrap_or(self.defaults[level])
    }

    fn put(&mut self, level: usize, index: u64, value: Fr) {
        if value == self.defaults[level] {
            self.nodes.remove(&(level, index));
        } else {
            self.nodes.insert((level, index), value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_tree_paths_open_to_root() {
        let tree = SparseMerkleTree::new(8);
        let empty_leaf = Account::default().hash();
        for index in [0, 1, 77, 255] {
            assert_eq!(tree.path(index).compute_root(empty_leaf), tree.root());
        }
    }

    #[test]
    fn updates_are_reflected_in_paths() {
        let mut tree = SparseMerkleTree::new(8);
        let empty_root = tree.root();
        tree.set(3, Fr::from(10u64));
        tree.set(200, Fr::from(20u64));
        assert_ne!(tree.root(), empty_root);

        for (index, leaf) in [(3, 10u64), (200, 20), (4, 0)] {
            let leaf = if leaf == 0 {
                Account::default().hash()
            } else {
                Fr::from(leaf)
            };
            assert_eq!(tree.path(index).compute_root(leaf), tree.root());
        }
        // A wrong leaf does not open to the root.
        assert_ne!(tree.path(3).compute_root(Fr::from(11u64)), tree.root());
    }

    #[test]
    fn resetting_a_leaf_restores_the_root_and_prunes_storage() {
        let mut tree = SparseMerkleTree::new(8);
        let empty_root = tree.root();
        tree.set(9, Fr::from(1u64));
        tree.set(9, Account::default().hash());
        assert_eq!(tree.root(), empty_root);
        assert!(tree.nodes.is_empty());
    }

    #[test]
    fn index_bits_are_little_endian() {
        let path = SparseMerkleTree::new(4).path(0b1010);
        assert_eq!(path.index_bits(), vec![false, true, false, true]);
    }
}
