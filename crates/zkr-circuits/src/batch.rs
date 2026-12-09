//! The batch state-transition circuit.
//!
//! A batch proves `old_root → new_root` through [`BATCH_SIZE`] slots. Every
//! slot performs the same two leaf updates (sender, then recipient), and the
//! operation kind decides which of them are identity updates:
//!
//! | kind       | sender update                | recipient update                     |
//! |------------|------------------------------|--------------------------------------|
//! | `Noop`     | identity                     | identity                             |
//! | `Deposit`  | identity                     | `+amount`, owner set to `(b, c)`     |
//! | `Transfer` | `-amount`, `nonce+1`, signed | `+amount` (must be registered)       |
//! | `Withdraw` | `-amount`, `nonce+1`, signed | identity                             |
//!
//! See `docs/protocol.md` for the full list of constraints.

use ark_ed_on_bn254::{constraints::EdwardsVar, EdwardsAffine};
use ark_ff::Zero;
use ark_r1cs_std::{fields::fp::FpVar, prelude::*};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use zkr_core::{
    params::{ADDRESS_BITS, BALANCE_BITS, BATCH_SIZE, TREE_DEPTH},
    poseidon::Domain,
    BatchWitness, Fr, OpKind, SlotWitness, State,
};

use crate::gadgets::{account::AccountVar, merkle::MerklePathVar, poseidon, signature};

/// Circuit proving one batch of rollup operations.
#[derive(Clone, Debug)]
pub struct BatchCircuit {
    witness: BatchWitness,
}

impl BatchCircuit {
    /// Wraps a batch witness produced by [`State::apply_batch`].
    ///
    /// # Panics
    ///
    /// If the witness does not have the shape fixed by the protocol
    /// parameters (a different shape would yield a different circuit).
    pub fn new(witness: BatchWitness) -> Self {
        assert_eq!(
            witness.slots.len(),
            BATCH_SIZE,
            "batch must have BATCH_SIZE slots"
        );
        for slot in &witness.slots {
            assert_eq!(slot.sender.path.siblings.len(), TREE_DEPTH);
            assert_eq!(slot.recipient.path.siblings.len(), TREE_DEPTH);
        }
        Self { witness }
    }

    /// A batch of no-ops on the genesis state. Used to derive the circuit
    /// shape for the trusted setup.
    pub fn blank() -> Self {
        Self::new(
            State::new()
                .apply_batch(&[])
                .expect("an empty batch is always valid"),
        )
    }

    /// The witness this circuit proves.
    pub fn witness(&self) -> &BatchWitness {
        &self.witness
    }

    /// Public inputs, in allocation order.
    pub fn public_inputs(&self) -> Vec<Fr> {
        self.witness.public_inputs()
    }
}

impl ConstraintSynthesizer<Fr> for BatchCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let old_root = FpVar::new_input(cs.clone(), || Ok(self.witness.old_root))?;
        let new_root = FpVar::new_input(cs.clone(), || Ok(self.witness.new_root))?;

        let mut root = old_root;
        for slot in &self.witness.slots {
            root = slot_constraints(cs.clone(), slot, &root)?;
        }
        root.enforce_equal(&new_root)
    }
}

/// Constrains one slot and returns the state root after it.
fn slot_constraints(
    cs: ConstraintSystemRef<Fr>,
    slot: &SlotWitness,
    root_in: &FpVar<Fr>,
) -> Result<FpVar<Fr>, SynthesisError> {
    let zero = FpVar::<Fr>::zero();

    // ---- Public data: (kind, a, b, c, amount) --------------------------------
    let [kind, a, b, c, amount] = slot
        .public
        .to_field_elements()
        .map(|value| FpVar::new_input(cs.clone(), || Ok(value)));
    let (kind, a, b, c, amount) = (kind?, a?, b?, c?, amount?);

    let is_kind = |k: OpKind| kind.is_eq(&FpVar::constant(k.to_field()));
    let is_noop = is_kind(OpKind::Noop)?;
    let is_deposit = is_kind(OpKind::Deposit)?;
    let is_transfer = is_kind(OpKind::Transfer)?;
    let is_withdraw = is_kind(OpKind::Withdraw)?;
    // Exactly one flag is set, i.e. `kind ∈ {0, 1, 2, 3}`.
    (FpVar::from(is_noop.clone())
        + FpVar::from(is_deposit.clone())
        + FpVar::from(is_transfer.clone())
        + FpVar::from(is_withdraw.clone()))
    .enforce_equal(&FpVar::one())?;
    let is_signed = &is_transfer | &is_withdraw;
    let is_credit = &is_deposit | &is_transfer;

    enforce_range(&amount, BALANCE_BITS)?;

    // ---- Sender: open against the incoming root ------------------------------
    let sender_path = MerklePathVar::new_witness(cs.clone(), &slot.sender.path)?;
    let sender_index = sender_path.index()?;
    let sender = AccountVar::new_witness(cs.clone(), &slot.sender.account)?;
    sender_path
        .root(cs.clone(), &sender.hash(cs.clone())?)?
        .enforce_equal(root_in)?;

    // ---- Authorisation: Schnorr signature by the sender's key ----------------
    let message = poseidon::hash(
        cs.clone(),
        Domain::TxMessage,
        &[
            kind.clone(),
            a.clone(),
            b.clone(),
            amount.clone(),
            sender.nonce.clone(),
        ],
    )?;
    // For unsigned slots every signature input is the identity / zero, so
    // the gadget is well defined; its final check is disabled.
    let pk_value = match slot.signature {
        Some(_) => slot
            .sender
            .account
            .pubkey
            .to_point()
            .unwrap_or(EdwardsAffine::zero()),
        None => EdwardsAffine::zero(),
    };
    let (r_value, s_value) = slot
        .signature
        .map(|sig| (sig.r, sig.s_as_base_field()))
        .unwrap_or((EdwardsAffine::zero(), Fr::zero()));
    let pk = EdwardsVar::new_witness(cs.clone(), || Ok(pk_value))?;
    let sig_r = EdwardsVar::new_witness(cs.clone(), || Ok(r_value))?;
    let sig_s = FpVar::new_witness(cs.clone(), || Ok(s_value))?;
    pk.x.conditional_enforce_equal(&sender.pk_x, &is_signed)?;
    pk.y.conditional_enforce_equal(&sender.pk_y, &is_signed)?;
    signature::verify(cs.clone(), &pk, &message, &sig_r, &sig_s, &is_signed)?;

    // ---- Sender update: debit and bump nonce ---------------------------------
    let debit = is_signed.select(&amount, &zero)?;
    let sender_balance = &sender.balance - &debit;
    // Underflow would wrap around the field and fail this range check.
    enforce_range(&sender_balance, BALANCE_BITS)?;
    let sender_after = AccountVar {
        pk_x: sender.pk_x.clone(),
        pk_y: sender.pk_y.clone(),
        balance: sender_balance,
        nonce: &sender.nonce + FpVar::from(is_signed.clone()),
    };
    let root_mid = sender_path.root(cs.clone(), &sender_after.hash(cs.clone())?)?;

    // ---- Recipient: open against the intermediate root -----------------------
    let recipient_path = MerklePathVar::new_witness(cs.clone(), &slot.recipient.path)?;
    let recipient_index = recipient_path.index()?;
    let recipient = AccountVar::new_witness(cs.clone(), &slot.recipient.account)?;
    recipient_path
        .root(cs.clone(), &recipient.hash(cs.clone())?)?
        .enforce_equal(&root_mid)?;

    // Deposits land in an empty slot or in the slot already owned by (b, c).
    let unregistered = recipient.pk_x.is_zero()?;
    let owned_by_depositor = &recipient.pk_x.is_eq(&b)? & &recipient.pk_y.is_eq(&c)?;
    (&unregistered | &owned_by_depositor).conditional_enforce_equal(&Boolean::TRUE, &is_deposit)?;
    // Transfers may only credit registered accounts.
    unregistered.conditional_enforce_equal(&Boolean::FALSE, &is_transfer)?;

    // ---- Recipient update: credit, and set the owner on deposits -------------
    let credit = is_credit.select(&amount, &zero)?;
    let recipient_balance = &recipient.balance + &credit;
    enforce_range(&recipient_balance, BALANCE_BITS)?;
    let recipient_after = AccountVar {
        pk_x: is_deposit.select(&b, &recipient.pk_x)?,
        pk_y: is_deposit.select(&c, &recipient.pk_y)?,
        balance: recipient_balance,
        nonce: recipient.nonce.clone(),
    };
    let root_out = recipient_path.root(cs.clone(), &recipient_after.hash(cs.clone())?)?;

    // ---- Bind the public data to the private witness -------------------------
    // a = deposit target, or sender of a signed operation, or 0.
    let expected_a =
        is_deposit.select(&recipient_index, &is_signed.select(&sender_index, &zero)?)?;
    a.enforce_equal(&expected_a)?;
    // b = recipient index for transfers, an L1 address for withdrawals,
    // the owner's pk.x for deposits and 0 for no-ops.
    b.conditional_enforce_equal(&recipient_index, &is_transfer)?;
    b.conditional_enforce_equal(&zero, &is_noop)?;
    enforce_range(&is_withdraw.select(&b, &zero)?, ADDRESS_BITS)?;
    // c = the owner's pk.y for deposits, 0 otherwise.
    c.conditional_enforce_equal(&zero, &!&is_deposit)?;
    amount.conditional_enforce_equal(&zero, &is_noop)?;

    Ok(root_out)
}

/// Enforces `0 <= value < 2^bits`.
fn enforce_range(value: &FpVar<Fr>, bits: usize) -> Result<(), SynthesisError> {
    let _ = value.to_bits_le_with_top_bits_zero(bits)?;
    Ok(())
}
