//! Witness data produced by the state machine and consumed by the circuit.

use crate::{
    account::Account,
    merkle::MerklePath,
    params::{BATCH_SIZE, NUM_PUBLIC_INPUTS},
    signature::Signature,
    tx::SlotPublicData,
    Fr,
};

/// An account opened against the state root at the time it is touched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountWitness {
    /// Account index (leaf position).
    pub index: u32,
    /// Account contents before the update.
    pub account: Account,
    /// Authentication path for `account`.
    pub path: MerklePath,
}

/// Everything the circuit needs to prove one slot of a batch.
///
/// Every slot performs two leaf updates, first on the *sender* and then on
/// the *recipient*. Operations that touch a single account (deposits,
/// withdrawals) or none (no-ops) use identity updates for the other one,
/// which keeps the circuit shape uniform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotWitness {
    /// Public data published on L1.
    pub public: SlotPublicData,
    /// Account debited by the slot, opened against `root_before`.
    pub sender: AccountWitness,
    /// Account credited by the slot, opened against the root after the
    /// sender update.
    pub recipient: AccountWitness,
    /// Sender's signature for transfers and withdrawals.
    pub signature: Option<Signature>,
    /// State root before the slot.
    pub root_before: Fr,
    /// State root after the slot.
    pub root_after: Fr,
}

/// A full batch: a state transition `old_root → new_root` made of
/// [`BATCH_SIZE`] slots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchWitness {
    /// State root before the batch.
    pub old_root: Fr,
    /// State root after the batch.
    pub new_root: Fr,
    /// Exactly [`BATCH_SIZE`] slots.
    pub slots: Vec<SlotWitness>,
}

impl BatchWitness {
    /// The public inputs of the batch circuit, in order:
    /// `[old_root, new_root, (kind, a, b, c, amount) × BATCH_SIZE]`.
    pub fn public_inputs(&self) -> Vec<Fr> {
        debug_assert_eq!(self.slots.len(), BATCH_SIZE);
        let mut inputs = Vec::with_capacity(NUM_PUBLIC_INPUTS);
        inputs.push(self.old_root);
        inputs.push(self.new_root);
        for slot in &self.slots {
            inputs.extend(slot.public.to_field_elements());
        }
        inputs
    }

    /// Public data of every slot.
    pub fn public_data(&self) -> Vec<SlotPublicData> {
        self.slots.iter().map(|slot| slot.public).collect()
    }
}
