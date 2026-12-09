//! Full prove/verify round trips. These run a real Groth16 setup, so they are
//! the slowest tests in the workspace.

use ark_ff::One;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use zkr_core::{
    params::NUM_PUBLIC_INPUTS, Deposit, Fr, L1Address, Operation, SecretKey, State, Transfer,
    Withdrawal,
};
use zkr_prover::{solidity, verify, Keys};

#[test]
fn proves_and_verifies_consecutive_batches() {
    let keys = Keys::dev().unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let alice = SecretKey::from_seed(b"alice");
    let bob = SecretKey::from_seed(b"bob");
    let mut state = State::new();

    let batch1 = state
        .apply_batch(&[
            Operation::Deposit(Deposit {
                account_index: 0,
                pubkey: alice.public_key(),
                amount: 100,
            }),
            Operation::Deposit(Deposit {
                account_index: 1,
                pubkey: bob.public_key(),
                amount: 100,
            }),
        ])
        .unwrap();
    let batch2 = state
        .apply_batch(&[
            Operation::Transfer(
                Transfer {
                    from: 0,
                    to: 1,
                    amount: 40,
                    nonce: 0,
                }
                .sign(&alice),
            ),
            Operation::Withdraw(
                Withdrawal {
                    from: 1,
                    recipient: L1Address([0xbb; 20]),
                    amount: 120,
                    nonce: 0,
                }
                .sign(&bob),
            ),
        ])
        .unwrap();
    assert_eq!(batch1.new_root, batch2.old_root);

    for batch in [&batch1, &batch2] {
        let proof = keys.prove(batch, &mut rng).unwrap();
        let inputs = batch.public_inputs();
        assert!(verify(&keys.verifying_key, &inputs, &proof).unwrap());

        // Any change to the public inputs invalidates the proof.
        for i in [0, 1, NUM_PUBLIC_INPUTS - 1] {
            let mut tampered = inputs.clone();
            tampered[i] += Fr::one();
            assert!(!verify(&keys.verifying_key, &tampered, &proof).unwrap());
        }
    }

    // A proof for batch 1 does not verify against batch 2's inputs.
    let proof1 = keys.prove(&batch1, &mut rng).unwrap();
    assert!(!verify(&keys.verifying_key, &batch2.public_inputs(), &proof1).unwrap());
}

#[test]
fn refuses_to_prove_an_invalid_witness() {
    let keys = Keys::dev().unwrap();
    let mut batch = State::new().apply_batch(&[]).unwrap();
    batch.new_root += Fr::one();
    let err = keys
        .prove(&batch, &mut ChaCha20Rng::seed_from_u64(2))
        .unwrap_err();
    assert!(matches!(err, zkr_prover::ProverError::InvalidWitness));
}

#[test]
fn dev_setup_is_reproducible_and_keys_round_trip() {
    let keys = Keys::dev().unwrap();
    let verifier = solidity::render_verifier(&keys.verifying_key, "test");
    assert_eq!(
        verifier,
        solidity::render_verifier(&Keys::dev().unwrap().verifying_key, "test")
    );
    assert!(verifier.contains(&format!("IC{NUM_PUBLIC_INPUTS}_Y")));

    let dir = std::env::temp_dir().join(format!("zkr-keys-{}", std::process::id()));
    keys.save(&dir).unwrap();
    let loaded = Keys::load(&dir).unwrap();
    assert_eq!(loaded.verifying_key, keys.verifying_key);
    assert_eq!(loaded.proving_key, keys.proving_key);
    std::fs::remove_dir_all(dir).unwrap();
}
