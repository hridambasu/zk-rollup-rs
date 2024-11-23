// proof of merkle tree root update of L1 and L2
pragma circom 2.0.0;

template StateTransition() {
    signal input oldRoot;
    signal input newRoot;
    signal input user;
    signal input oldBalance;
    signal input newBalance;
    signal input pathElements[16];
    signal input pathIndices[16];
    signal input transferAmount;
    signal output valid;

    component inclusion = MerkleTreeInclusion();
    inclusion.leaf <== Poseidon([user, oldBalance]);
    inclusion.root <== oldRoot;
    inclusion.pathElements <== pathElements;
    inclusion.pathIndices <== pathIndices;

    signal finalBalance;
    finalBalance <== oldBalance - transferAmount;
    signal newLeaf;
    newLeaf <== Poseidon([user, finalBalance]);

    component inclusionUpdated = MerkleTreeInclusion();
    inclusionUpdated.leaf <== newLeaf;
    inclusionUpdated.root <== newRoot;
    inclusionUpdated.pathElements <== pathElements;
    inclusionUpdated.pathIndices <== pathIndices;

    valid <== inclusion.valid && inclusionUpdated.valid;
}
