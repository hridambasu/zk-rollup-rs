# zk-rollup-rs
Basic zkrollup in Rust using SP1

Generate zk-Proofs

Compile the circuits:

circom circuits/merkle_tree.circom --r1cs --wasm --sym
circom circuits/state_transition.circom --r1cs --wasm --sym

Generate proof:

snarkjs groth16 setup merkle_tree.r1cs powersOfTau28_hez_final_10.ptau merkle_tree_0000.zkey
snarkjs zkey export verificationkey merkle_tree_0000.zkey verification_key.json
snarkjs groth16 prove merkle_tree_0000.zkey witness.wtns proof.json public.json

Verify proof:

snarkjs groth16 verify verification_key.json public.json proof.json

Run Tests

npx hardhat test




