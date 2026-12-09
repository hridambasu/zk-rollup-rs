//! Soundness and completeness tests for the batch circuit.

use ark_ff::One;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use zkr_circuits::{circuit_stats, BatchCircuit};
use zkr_core::{
    params::NUM_PUBLIC_INPUTS, BatchWitness, Deposit, Fr, L1Address, OpKind, Operation, SecretKey,
    State, Transfer, Withdrawal,
};

fn is_satisfied(witness: BatchWitness) -> bool {
    let cs = ConstraintSystem::<Fr>::new_ref();
    BatchCircuit::new(witness)
        .generate_constraints(cs.clone())
        .unwrap();
    cs.is_satisfied().unwrap()
}

struct Fixture {
    state: State,
    alice: SecretKey,
    bob: SecretKey,
}

fn deposit(sk: &SecretKey, index: u32, amount: u128) -> Operation {
    Operation::Deposit(Deposit {
        account_index: index,
        pubkey: sk.public_key(),
        amount,
    })
}

fn transfer(sk: &SecretKey, from: u32, to: u32, amount: u128, nonce: u64) -> Operation {
    Operation::Transfer(
        Transfer {
            from,
            to,
            amount,
            nonce,
        }
        .sign(sk),
    )
}

fn withdraw(sk: &SecretKey, from: u32, amount: u128, nonce: u64) -> Operation {
    Operation::Withdraw(
        Withdrawal {
            from,
            recipient: L1Address([0x11; 20]),
            amount,
            nonce,
        }
        .sign(sk),
    )
}

fn funded() -> Fixture {
    let alice = SecretKey::from_seed(b"alice");
    let bob = SecretKey::from_seed(b"bob");
    let mut state = State::new();
    state
        .apply_batch(&[deposit(&alice, 0, 1_000), deposit(&bob, 1, 500)])
        .unwrap();
    Fixture { state, alice, bob }
}

/// A batch exercising every operation kind.
fn mixed_batch(f: &mut Fixture) -> BatchWitness {
    f.state
        .apply_batch(&[
            transfer(&f.alice, 0, 1, 300, 0),
            withdraw(&f.bob, 1, 200, 0),
            deposit(&f.alice, 0, 50),
        ])
        .unwrap()
}

#[test]
fn blank_batch_is_satisfied() {
    assert!(is_satisfied(BatchCircuit::blank().witness().clone()));
}

#[test]
fn deposit_batch_is_satisfied() {
    let alice = SecretKey::from_seed(b"alice");
    let bob = SecretKey::from_seed(b"bob");
    let witness = State::new()
        .apply_batch(&[
            deposit(&alice, 0, 10),
            deposit(&bob, 1, 20),
            deposit(&alice, 0, 5),
        ])
        .unwrap();
    assert!(is_satisfied(witness));
}

#[test]
fn mixed_batch_is_satisfied() {
    let mut f = funded();
    assert!(is_satisfied(mixed_batch(&mut f)));
}

#[test]
fn self_transfer_is_satisfied() {
    let mut f = funded();
    let witness = f
        .state
        .apply_batch(&[transfer(&f.alice, 0, 0, 10, 0)])
        .unwrap();
    assert!(is_satisfied(witness));
}

#[test]
fn rejects_wrong_new_root() {
    let mut f = funded();
    let mut witness = mixed_batch(&mut f);
    witness.new_root += Fr::one();
    assert!(!is_satisfied(witness));
}

#[test]
fn rejects_tampered_public_amount() {
    let mut f = funded();
    let mut witness = mixed_batch(&mut f);
    witness.slots[0].public.amount += 1;
    assert!(!is_satisfied(witness));
}

#[test]
fn rejects_overdraft_even_with_valid_signature() {
    let mut f = funded();
    let mut witness = f
        .state
        .apply_batch(&[transfer(&f.alice, 0, 1, 1_000, 0)])
        .unwrap();
    // Re-sign a transfer of more than Alice owns. The signature is valid, but
    // the debited balance wraps around the field and fails the range check.
    let overdraft = Transfer {
        from: 0,
        to: 1,
        amount: 1_001,
        nonce: 0,
    };
    witness.slots[0].public.amount = overdraft.amount;
    witness.slots[0].signature = Some(f.alice.sign(overdraft.message()));
    assert!(!is_satisfied(witness));
}

#[test]
fn rejects_redirected_withdrawal() {
    let mut f = funded();
    let mut witness = mixed_batch(&mut f);
    witness.slots[1].public.b = L1Address([0x22; 20]).to_field();
    assert!(!is_satisfied(witness));
}

#[test]
fn rejects_changed_operation_kind() {
    let mut f = funded();
    let mut witness = mixed_batch(&mut f);
    witness.slots[0].public.kind = OpKind::Withdraw;
    assert!(!is_satisfied(witness));
}

#[test]
fn rejects_forged_signature() {
    let mut f = funded();
    let mut witness = mixed_batch(&mut f);
    let message = Transfer {
        from: 0,
        to: 1,
        amount: 300,
        nonce: 0,
    }
    .message();
    witness.slots[0].signature = Some(f.bob.sign(message));
    assert!(!is_satisfied(witness));
}

#[test]
fn rejects_missing_signature() {
    let mut f = funded();
    let mut witness = mixed_batch(&mut f);
    witness.slots[1].signature = None;
    assert!(!is_satisfied(witness));
}

#[test]
fn rejects_deposit_to_account_owned_by_another_key() {
    let mut f = funded();
    let mut witness = mixed_batch(&mut f);
    // Slot 2 deposits into Alice's account; claim it is Bob's key instead.
    let bob = f.bob.public_key();
    witness.slots[2].public.b = bob.x;
    witness.slots[2].public.c = bob.y;
    assert!(!is_satisfied(witness));
}

#[test]
fn rejects_nonzero_noop_data() {
    let mut f = funded();
    let mut witness = mixed_batch(&mut f);
    witness.slots[3].public.amount = 1;
    assert!(!is_satisfied(witness));
}

#[test]
fn circuit_shape_matches_parameters() {
    let stats = circuit_stats().unwrap();
    assert_eq!(stats.public_inputs, NUM_PUBLIC_INPUTS);
    assert_eq!(
        BatchCircuit::blank().public_inputs().len(),
        NUM_PUBLIC_INPUTS
    );
    println!("{stats:?}");
}
