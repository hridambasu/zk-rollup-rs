//! `zkr`: command line interface of the zkr zk-rollup.

mod fixture;
mod scenario;

use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use zkr_circuits::circuit_stats;
use zkr_core::{
    params::{BATCH_SIZE, MAX_ACCOUNTS, NUM_PUBLIC_INPUTS, TREE_DEPTH},
    Fr, OpKind, State,
};
use zkr_prover::{solidity, verify, Keys, DEV_SETUP_SEED};

use crate::{
    fixture::Fixture,
    scenario::{format_units, scenario, Scenario},
};

#[derive(Parser)]
#[command(name = "zkr", version, about = "Prover toolkit for the zkr zk-rollup")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print protocol parameters and the size of the batch circuit.
    Info,
    /// Run a Groth16 setup for the batch circuit and save the keys.
    Setup {
        /// Directory to write `batch.pk` and `batch.vk` to.
        #[arg(long, default_value = "keys")]
        out: PathBuf,
        /// Use the deterministic development seed (insecure, reproducible).
        #[arg(long, conflicts_with = "seed")]
        dev: bool,
        /// Seed the setup RNG explicitly (insecure, reproducible).
        #[arg(long)]
        seed: Option<u64>,
        /// Also write the matching Solidity verifier to this path.
        #[arg(long)]
        verifier: Option<PathBuf>,
    },
    /// Run a two-batch rollup locally: deposits, transfers and a withdrawal,
    /// each batch proven and verified.
    Demo {
        /// Load keys from this directory instead of running a fresh setup.
        #[arg(long)]
        keys: Option<PathBuf>,
    },
    /// Regenerate the Solidity verifier, protocol constants and contract test
    /// fixture from the development setup.
    Generate {
        /// Path to the Hardhat project.
        #[arg(long, default_value = "contracts")]
        contracts: PathBuf,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Info => info(),
        Command::Setup {
            out,
            dev,
            seed,
            verifier,
        } => setup(&out, dev, seed, verifier.as_deref()),
        Command::Demo { keys } => demo(keys.as_deref()),
        Command::Generate { contracts } => generate(&contracts),
    }
}

fn info() -> Result<()> {
    let stats = circuit_stats()?;
    println!("Protocol parameters");
    println!("  tree depth        {TREE_DEPTH} ({MAX_ACCOUNTS} accounts)");
    println!("  batch size        {BATCH_SIZE} operations");
    println!("  public inputs     {NUM_PUBLIC_INPUTS}");
    println!(
        "  genesis root      {}",
        solidity::to_hex(&State::genesis_root())
    );
    println!("Batch circuit");
    println!("  constraints       {}", stats.constraints);
    println!("  witness variables {}", stats.witnesses);
    Ok(())
}

fn setup(out: &Path, dev: bool, seed: Option<u64>, verifier: Option<&Path>) -> Result<()> {
    let (mut rng, provenance) = match (dev, seed) {
        (true, _) => (
            ChaCha20Rng::seed_from_u64(DEV_SETUP_SEED),
            dev_provenance(),
        ),
        (false, Some(seed)) => (
            ChaCha20Rng::seed_from_u64(seed),
            format!("Verifying key from a setup seeded with {seed:#x}. Insecure: the seed reveals the trapdoor."),
        ),
        (false, None) => (
            ChaCha20Rng::from_entropy(),
            "Verifying key from a single-party Groth16 setup.".to_owned(),
        ),
    };
    if dev || seed.is_some() {
        eprintln!("warning: seeded setups are reproducible and therefore insecure");
    }

    let start = Instant::now();
    let keys = Keys::setup(&mut rng)?;
    keys.save(out)
        .with_context(|| format!("writing keys to {}", out.display()))?;
    println!(
        "Setup finished in {:.1?}; keys written to {}",
        start.elapsed(),
        out.display()
    );
    if let Some(path) = verifier {
        write(
            path,
            &solidity::render_verifier(&keys.verifying_key, &provenance),
        )?;
    }
    Ok(())
}

fn demo(keys_dir: Option<&Path>) -> Result<()> {
    let scenario = scenario();
    let stats = circuit_stats()?;
    println!(
        "zkr demo: {} batches of {BATCH_SIZE} slots, {} constraints per batch\n",
        scenario.steps.len(),
        stats.constraints
    );

    let start = Instant::now();
    let keys = match keys_dir {
        Some(dir) => {
            Keys::load(dir).with_context(|| format!("loading keys from {}", dir.display()))?
        }
        None => Keys::dev()?,
    };
    println!("Keys ready in {:.1?}\n", start.elapsed());

    let mut rng = ChaCha20Rng::from_entropy();
    let mut state = State::new();
    for (i, step) in scenario.steps.iter().enumerate() {
        let batch = state.apply_batch(&step.ops)?;
        println!(
            "Batch #{}  {} -> {}",
            i + 1,
            short(&batch.old_root),
            short(&batch.new_root)
        );
        for slot in &batch.slots {
            println!("  {}", describe(&scenario, slot));
        }
        let start = Instant::now();
        let proof = keys.prove(&batch, &mut rng)?;
        let proved = start.elapsed();
        let valid = verify(&keys.verifying_key, &batch.public_inputs(), &proof)?;
        println!(
            "  proof generated in {proved:.1?}, verification {}\n",
            if valid { "passed" } else { "FAILED" }
        );
    }

    println!("Final L2 balances");
    for actor in &scenario.actors {
        let account = state.account(actor.index);
        println!(
            "  #{} {:<6} {:>8}  (nonce {})",
            actor.index,
            actor.name,
            format_units(account.balance),
            account.nonce
        );
    }
    Ok(())
}

fn generate(contracts: &Path) -> Result<()> {
    let generated = contracts.join("src/generated");
    let fixtures = contracts.join("test/fixtures");

    let start = Instant::now();
    let keys = Keys::dev()?;
    println!("Development setup finished in {:.1?}", start.elapsed());

    write(
        &generated.join("RollupParams.sol"),
        &solidity::render_params(),
    )?;
    write(
        &generated.join("Groth16Verifier.sol"),
        &solidity::render_verifier(&keys.verifying_key, &dev_provenance()),
    )?;

    // Proofs are made with a seeded RNG too, so the fixture is reproducible.
    let mut rng = ChaCha20Rng::seed_from_u64(DEV_SETUP_SEED.wrapping_add(1));
    let scenario = scenario();
    let mut state = State::new();
    let mut batches = Vec::new();
    for step in &scenario.steps {
        let batch = state.apply_batch(&step.ops)?;
        let proof = keys.prove(&batch, &mut rng)?;
        batches.push((batch, proof));
    }
    let fixture = Fixture::new(&scenario, &batches, &state);
    write(
        &fixtures.join("e2e.json"),
        &(serde_json::to_string_pretty(&fixture)? + "\n"),
    )?;
    Ok(())
}

fn dev_provenance() -> String {
    format!(
        "Verifying key from the deterministic development setup (seed {DEV_SETUP_SEED:#x}). \
         The seed reveals the setup trapdoor: do not use this verifier to secure real funds."
    )
}

fn write(path: &Path, contents: &str) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(())
}

fn short(root: &Fr) -> String {
    let hex = solidity::to_hex(root);
    format!("{}..{}", &hex[..8], &hex[hex.len() - 6..])
}

fn describe(scenario: &Scenario, slot: &zkr_core::SlotWitness) -> String {
    let p = &slot.public;
    let amount = format_units(p.amount);
    match p.kind {
        OpKind::Noop => "noop".to_owned(),
        OpKind::Deposit => format!(
            "deposit   {:<15} +{amount}",
            scenario.name(slot.recipient.index)
        ),
        OpKind::Transfer => format!(
            "transfer  {:<15} {amount}",
            format!(
                "{} -> {}",
                scenario.name(slot.sender.index),
                scenario.name(slot.recipient.index)
            )
        ),
        OpKind::Withdraw => {
            let hex = solidity::to_hex(&p.b);
            format!(
                "withdraw  {:<15} {amount} to 0x{}",
                scenario.name(slot.sender.index),
                &hex[hex.len() - 40..]
            )
        }
    }
}
