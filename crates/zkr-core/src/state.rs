//! The L2 state machine.
//!
//! [`State`] applies operations natively, enforcing exactly the rules of the
//! batch circuit, and records the Merkle witnesses the prover needs.

use std::collections::BTreeMap;

use crate::{
    account::Account,
    error::StateError,
    merkle::SparseMerkleTree,
    params::{BATCH_SIZE, MAX_ACCOUNTS, TREE_DEPTH},
    signature::Signature,
    tx::Operation,
    witness::{AccountWitness, BatchWitness, SlotWitness},
    Fr,
};

/// L2 state: the account tree plus the plaintext accounts behind it.
#[derive(Clone, Debug)]
pub struct State {
    tree: SparseMerkleTree,
    accounts: BTreeMap<u32, Account>,
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

impl State {
    /// The empty genesis state.
    pub fn new() -> Self {
        Self {
            tree: SparseMerkleTree::new(TREE_DEPTH),
            accounts: BTreeMap::new(),
        }
    }

    /// Root of the empty genesis state.
    pub fn genesis_root() -> Fr {
        SparseMerkleTree::empty_root(TREE_DEPTH)
    }

    /// Current state root.
    pub fn root(&self) -> Fr {
        self.tree.root()
    }

    /// The account at `index` (the empty account if unused).
    pub fn account(&self, index: u32) -> Account {
        self.accounts.get(&index).copied().unwrap_or_default()
    }

    /// All non-empty accounts, ordered by index.
    pub fn accounts(&self) -> impl Iterator<Item = (u32, &Account)> {
        self.accounts
            .iter()
            .map(|(index, account)| (*index, account))
    }

    /// Applies `ops` (at most [`BATCH_SIZE`]) as a single batch, padding with
    /// no-ops. The batch is atomic: on error the state is left unchanged.
    pub fn apply_batch(&mut self, ops: &[Operation]) -> Result<BatchWitness, StateError> {
        if ops.len() > BATCH_SIZE {
            return Err(StateError::BatchTooLarge(ops.len()));
        }
        let mut next = self.clone();
        let old_root = next.root();
        let slots = ops
            .iter()
            .chain(std::iter::repeat(&Operation::Noop))
            .take(BATCH_SIZE)
            .map(|op| next.apply(op))
            .collect::<Result<Vec<_>, _>>()?;
        *self = next;
        Ok(BatchWitness {
            old_root,
            new_root: self.root(),
            slots,
        })
    }

    /// Applies a single operation. On error the state is left unchanged.
    pub fn apply(&mut self, op: &Operation) -> Result<SlotWitness, StateError> {
        let root_before = self.root();
        let public = op.public_data();
        let signature = match op {
            Operation::Transfer(t) => Some(t.signature),
            Operation::Withdraw(w) => Some(w.signature),
            Operation::Noop | Operation::Deposit(_) => None,
        };

        // Work out both leaf updates before touching the tree.
        let (sender_index, sender_after, recipient_index, recipient_after) = match op {
            Operation::Noop => {
                let account = self.account(0);
                (0, account, 0, account)
            }
            Operation::Deposit(d) => {
                let index = d.account_index;
                check_index(index)?;
                if d.pubkey.x == Fr::from(0u64) {
                    return Err(StateError::InvalidPublicKey);
                }
                let account = self.account(index);
                if account.is_registered() && account.pubkey != d.pubkey {
                    return Err(StateError::PubkeyMismatch(index));
                }
                let credited = Account {
                    pubkey: d.pubkey,
                    balance: account
                        .balance
                        .checked_add(d.amount)
                        .ok_or(StateError::BalanceOverflow(index))?,
                    nonce: account.nonce,
                };
                (index, account, index, credited)
            }
            Operation::Transfer(signed) => {
                let tx = signed.tx;
                check_index(tx.to)?;
                let sender_after = self.debit(
                    tx.from,
                    tx.amount,
                    tx.nonce,
                    tx.message(),
                    &signed.signature,
                )?;
                let recipient = if tx.to == tx.from {
                    sender_after
                } else {
                    self.account(tx.to)
                };
                if !recipient.is_registered() {
                    return Err(StateError::UnregisteredAccount(tx.to));
                }
                let recipient_after = Account {
                    balance: recipient
                        .balance
                        .checked_add(tx.amount)
                        .ok_or(StateError::BalanceOverflow(tx.to))?,
                    ..recipient
                };
                (tx.from, sender_after, tx.to, recipient_after)
            }
            Operation::Withdraw(signed) => {
                let tx = signed.tx;
                let sender_after = self.debit(
                    tx.from,
                    tx.amount,
                    tx.nonce,
                    tx.message(),
                    &signed.signature,
                )?;
                (tx.from, sender_after, tx.from, sender_after)
            }
        };

        let sender = self.touch(sender_index, sender_after);
        let recipient = self.touch(recipient_index, recipient_after);

        Ok(SlotWitness {
            public,
            sender,
            recipient,
            signature,
            root_before,
            root_after: self.root(),
        })
    }

    /// Validates a signed debit of `amount` from `index` and returns the
    /// sender account after it.
    fn debit(
        &self,
        index: u32,
        amount: u128,
        nonce: u64,
        message: Fr,
        signature: &Signature,
    ) -> Result<Account, StateError> {
        check_index(index)?;
        let sender = self.account(index);
        if !sender.is_registered() {
            return Err(StateError::UnregisteredAccount(index));
        }
        if nonce != sender.nonce {
            return Err(StateError::BadNonce {
                account: index,
                expected: sender.nonce,
                got: nonce,
            });
        }
        if !sender.pubkey.verify(message, signature) {
            return Err(StateError::InvalidSignature(index));
        }
        if amount > sender.balance {
            return Err(StateError::InsufficientBalance {
                account: index,
                balance: sender.balance,
                amount,
            });
        }
        Ok(Account {
            balance: sender.balance - amount,
            nonce: sender
                .nonce
                .checked_add(1)
                .ok_or(StateError::NonceOverflow(index))?,
            ..sender
        })
    }

    /// Opens `index` against the current root, then writes `updated`.
    fn touch(&mut self, index: u32, updated: Account) -> AccountWitness {
        let witness = AccountWitness {
            index,
            account: self.account(index),
            path: self.tree.path(u64::from(index)),
        };
        self.tree.set(u64::from(index), updated.hash());
        if updated == Account::default() {
            self.accounts.remove(&index);
        } else {
            self.accounts.insert(index, updated);
        }
        witness
    }
}

fn check_index(index: u32) -> Result<(), StateError> {
    if u64::from(index) < MAX_ACCOUNTS {
        Ok(())
    } else {
        Err(StateError::IndexOutOfRange(u64::from(index)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        signature::SecretKey,
        tx::{Deposit, L1Address, Transfer, Withdrawal},
    };

    struct User {
        sk: SecretKey,
        index: u32,
    }

    impl User {
        fn new(seed: &str, index: u32) -> Self {
            Self {
                sk: SecretKey::from_seed(seed.as_bytes()),
                index,
            }
        }

        fn deposit(&self, amount: u128) -> Operation {
            Operation::Deposit(Deposit {
                account_index: self.index,
                pubkey: self.sk.public_key(),
                amount,
            })
        }

        fn transfer(&self, to: &User, amount: u128, nonce: u64) -> Operation {
            Operation::Transfer(
                Transfer {
                    from: self.index,
                    to: to.index,
                    amount,
                    nonce,
                }
                .sign(&self.sk),
            )
        }

        fn withdraw(&self, amount: u128, nonce: u64) -> Operation {
            Operation::Withdraw(
                Withdrawal {
                    from: self.index,
                    recipient: L1Address([0xaa; 20]),
                    amount,
                    nonce,
                }
                .sign(&self.sk),
            )
        }
    }

    fn funded() -> (State, User, User) {
        let alice = User::new("alice", 0);
        let bob = User::new("bob", 1);
        let mut state = State::new();
        state
            .apply_batch(&[alice.deposit(100), bob.deposit(50)])
            .unwrap();
        (state, alice, bob)
    }

    #[test]
    fn genesis_root_matches_empty_state() {
        assert_eq!(State::new().root(), State::genesis_root());
    }

    #[test]
    fn deposits_create_and_top_up_accounts() {
        let (mut state, alice, _) = funded();
        assert_eq!(state.account(0).balance, 100);
        assert_eq!(state.account(0).pubkey, alice.sk.public_key());
        state.apply(&alice.deposit(25)).unwrap();
        assert_eq!(state.account(0).balance, 125);
    }

    #[test]
    fn transfer_and_withdraw_update_balances_and_nonces() {
        let (mut state, alice, bob) = funded();
        state
            .apply_batch(&[alice.transfer(&bob, 30, 0), bob.withdraw(60, 0)])
            .unwrap();
        assert_eq!(state.account(0).balance, 70);
        assert_eq!(state.account(0).nonce, 1);
        assert_eq!(state.account(1).balance, 20);
        assert_eq!(state.account(1).nonce, 1);
    }

    #[test]
    fn self_transfer_only_bumps_nonce() {
        let (mut state, alice, _) = funded();
        let me = User::new("alice", 0);
        state.apply(&alice.transfer(&me, 40, 0)).unwrap();
        assert_eq!(state.account(0).balance, 100);
        assert_eq!(state.account(0).nonce, 1);
    }

    #[test]
    fn witnesses_open_against_the_right_roots() {
        let (mut state, alice, bob) = funded();
        let slot = state.apply(&alice.transfer(&bob, 10, 0)).unwrap();
        let sender_leaf = slot.sender.account.hash();
        assert_eq!(slot.sender.path.compute_root(sender_leaf), slot.root_before);
        assert_eq!(state.root(), slot.root_after);
    }

    #[test]
    fn rejects_invalid_operations() {
        let (mut state, alice, bob) = funded();
        let carol = User::new("carol", 2);
        let root = state.root();

        let cases = [
            (
                alice.transfer(&bob, 10, 1),
                StateError::BadNonce {
                    account: 0,
                    expected: 0,
                    got: 1,
                },
            ),
            (
                alice.transfer(&bob, 101, 0),
                StateError::InsufficientBalance {
                    account: 0,
                    balance: 100,
                    amount: 101,
                },
            ),
            (
                alice.transfer(&carol, 1, 0),
                StateError::UnregisteredAccount(2),
            ),
            (carol.withdraw(1, 0), StateError::UnregisteredAccount(2)),
            (
                Operation::Deposit(Deposit {
                    account_index: 0,
                    pubkey: bob.sk.public_key(),
                    amount: 1,
                }),
                StateError::PubkeyMismatch(0),
            ),
        ];
        for (op, expected) in cases {
            assert_eq!(state.apply(&op).unwrap_err(), expected);
            assert_eq!(state.root(), root, "failed op must not change state");
        }
    }

    #[test]
    fn rejects_forged_signatures() {
        let (mut state, alice, bob) = funded();
        let Operation::Transfer(mut signed) = alice.transfer(&bob, 10, 0) else {
            unreachable!()
        };
        signed.signature = bob.sk.sign(signed.tx.message());
        assert_eq!(
            state.apply(&Operation::Transfer(signed)).unwrap_err(),
            StateError::InvalidSignature(0)
        );
    }

    #[test]
    fn batches_are_atomic_and_bounded() {
        let (mut state, alice, bob) = funded();
        let root = state.root();
        let err = state
            .apply_batch(&[alice.transfer(&bob, 10, 0), alice.transfer(&bob, 10, 0)])
            .unwrap_err();
        assert!(matches!(err, StateError::BadNonce { .. }));
        assert_eq!(state.root(), root);

        let too_many = vec![Operation::Noop; BATCH_SIZE + 1];
        assert_eq!(
            state.apply_batch(&too_many).unwrap_err(),
            StateError::BatchTooLarge(BATCH_SIZE + 1)
        );
    }

    #[test]
    fn batch_witness_chains_roots_and_pads() {
        let (mut state, alice, bob) = funded();
        let batch = state.apply_batch(&[alice.transfer(&bob, 1, 0)]).unwrap();
        assert_eq!(batch.slots.len(), BATCH_SIZE);
        assert_eq!(batch.slots[0].root_before, batch.old_root);
        for pair in batch.slots.windows(2) {
            assert_eq!(pair[0].root_after, pair[1].root_before);
        }
        assert_eq!(batch.slots.last().unwrap().root_after, batch.new_root);
        assert_eq!(
            batch.public_inputs().len(),
            crate::params::NUM_PUBLIC_INPUTS
        );
    }
}
