// proof of batching 
pragma circom 2.0.0;

template MerkleTreeInclusion() {
    signal input leaf;        // The user's hashed deposit (e.g., Poseidon(user, amount))
    signal input root;        // The Merkle root
    signal input pathElements[16]; // Path elements (sibling hashes)
    signal input pathIndices[16];  // Path indices (0 or 1 for left/right)

    signal output valid;

    var hash = leaf;

    for (var i = 0; i < 16; i++) {
        signal nextHash;
        if (pathIndices[i] == 0) {
            nextHash <== Poseidon([hash, pathElements[i]]);
        } else {
            nextHash <== Poseidon([pathElements[i], hash]);
        }
        hash <== nextHash;
    }

    valid <== (hash == root); // Verify the final hash matches the root
}
