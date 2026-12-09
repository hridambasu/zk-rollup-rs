//! The scripted scenario behind `zkr demo` and the end-to-end test fixture.

use zkr_core::{Deposit, L1Address, Operation, SecretKey, Transfer, Withdrawal};

/// One token, assuming 18 decimals.
pub const TOKEN: u128 = 1_000_000_000_000_000_000;

/// A rollup user.
pub struct Actor {
    /// Display name.
    pub name: &'static str,
    /// L2 signing key.
    pub sk: SecretKey,
    /// L2 account index (assigned by the L1 contract on first deposit).
    pub index: u32,
    /// L1 wallet; these are Hardhat's first two default accounts, so the
    /// contract tests can act as these users.
    pub l1: L1Address,
}

/// Work done for one batch: the deposits that must be queued on L1
/// beforehand, and the operations the batch contains.
pub struct Step {
    /// Deposits made on L1 before this batch, in queue order.
    pub l1_deposits: Vec<Deposit>,
    /// Operations in the batch.
    pub ops: Vec<Operation>,
}

/// Actors and steps.
pub struct Scenario {
    /// Users, indexed by account index.
    pub actors: Vec<Actor>,
    /// Batches, in order.
    pub steps: Vec<Step>,
}

impl Scenario {
    /// Name of the actor owning `index`.
    pub fn name(&self, index: u32) -> &'static str {
        self.actors
            .iter()
            .find(|a| a.index == index)
            .map_or("?", |a| a.name)
    }
}

fn deposit(actor: &Actor, amount: u128) -> Deposit {
    Deposit {
        account_index: actor.index,
        pubkey: actor.sk.public_key(),
        amount,
    }
}

fn transfer(from: &Actor, to: &Actor, amount: u128, nonce: u64) -> Operation {
    Operation::Transfer(
        Transfer {
            from: from.index,
            to: to.index,
            amount,
            nonce,
        }
        .sign(&from.sk),
    )
}

fn withdraw(from: &Actor, amount: u128, nonce: u64) -> Operation {
    Operation::Withdraw(
        Withdrawal {
            from: from.index,
            recipient: from.l1,
            amount,
            nonce,
        }
        .sign(&from.sk),
    )
}

/// Alice and Bob bridge in, pay each other, and Bob withdraws to L1.
///
/// | batch | operations                                              |
/// |-------|---------------------------------------------------------|
/// | 1     | deposit A 1000, deposit B 500, A → B 300                |
/// | 2     | B → A 50, B withdraws 400 to L1, deposit A 200          |
///
/// Final L2 balances: Alice 950, Bob 350. Bob can claim 400 on L1.
pub fn scenario() -> Scenario {
    let alice = Actor {
        name: "alice",
        sk: SecretKey::from_seed(b"zkr/demo/alice"),
        index: 0,
        l1: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
            .parse()
            .expect("valid address"),
    };
    let bob = Actor {
        name: "bob",
        sk: SecretKey::from_seed(b"zkr/demo/bob"),
        index: 1,
        l1: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
            .parse()
            .expect("valid address"),
    };

    let alice_1000 = deposit(&alice, 1_000 * TOKEN);
    let bob_500 = deposit(&bob, 500 * TOKEN);
    let alice_200 = deposit(&alice, 200 * TOKEN);

    let steps = vec![
        Step {
            l1_deposits: vec![alice_1000, bob_500],
            ops: vec![
                Operation::Deposit(alice_1000),
                Operation::Deposit(bob_500),
                transfer(&alice, &bob, 300 * TOKEN, 0),
            ],
        },
        Step {
            l1_deposits: vec![alice_200],
            ops: vec![
                transfer(&bob, &alice, 50 * TOKEN, 0),
                withdraw(&bob, 400 * TOKEN, 1),
                Operation::Deposit(alice_200),
            ],
        },
    ];

    Scenario {
        actors: vec![alice, bob],
        steps,
    }
}

/// Formats an amount with 18 decimals, trimming trailing zeros.
pub fn format_units(amount: u128) -> String {
    let whole = amount / TOKEN;
    let frac = amount % TOKEN;
    if frac == 0 {
        whole.to_string()
    } else {
        let frac = format!("{frac:018}");
        format!("{whole}.{}", frac.trim_end_matches('0'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zkr_core::State;

    #[test]
    fn scenario_is_valid() {
        let scenario = scenario();
        let mut state = State::new();
        for step in &scenario.steps {
            state.apply_batch(&step.ops).unwrap();
        }
        assert_eq!(state.account(0).balance, 950 * TOKEN);
        assert_eq!(state.account(1).balance, 350 * TOKEN);
    }

    #[test]
    fn formats_units() {
        assert_eq!(format_units(1_000 * TOKEN), "1000");
        assert_eq!(format_units(TOKEN / 2), "0.5");
    }
}
