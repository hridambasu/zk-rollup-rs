import { anyValue } from "@nomicfoundation/hardhat-chai-matchers/withArgs";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { expect } from "chai";
import { MaxUint256, parseEther } from "ethers";
import { ethers } from "hardhat";

import { Q, batchOps, batchProof, fixture, publicInputs, type FixtureBatch } from "./helpers";

/**
 * Replays the scenario of `zkr generate` against the generated Groth16 verifier:
 * every proof here was produced by the Rust prover.
 */
describe("End to end (real Groth16 proofs)", function () {
  async function deployFixture() {
    const [alice, bob, relayer] = await ethers.getSigners();
    const token = await ethers.deployContract("MockERC20", ["Rollup Token", "RTK"]);
    const verifier = await ethers.deployContract("Groth16Verifier");
    const rollup = await ethers.deployContract("ZkRollup", [token, verifier]);
    for (const user of [alice, bob]) {
      await token.mint(user, parseEther("10000"));
      await token.connect(user).approve(rollup, MaxUint256);
    }
    const signers = { alice, bob };
    return { alice, bob, relayer, signers, token, verifier, rollup };
  }

  type Env = Awaited<ReturnType<typeof deployFixture>>;

  async function queueDeposits(env: Env, batch: FixtureBatch) {
    for (const d of batch.deposits) {
      const signer = env.signers[d.account as "alice" | "bob"];
      await expect(env.rollup.connect(signer).deposit(d.pubKeyX, d.pubKeyY, d.amount))
        .to.emit(env.rollup, "DepositQueued")
        .withArgs(anyValue, d.accountIndex, signer.address, d.amount);
    }
  }

  it("uses the Hardhat default accounts as the scenario's L1 wallets", async function () {
    const { alice, bob } = await loadFixture(deployFixture);
    const wallets = Object.fromEntries(fixture.accounts.map((a) => [a.name, a.l1Address]));
    expect(wallets.alice).to.equal(alice.address.toLowerCase());
    expect(wallets.bob).to.equal(bob.address.toLowerCase());
  });

  describe("Groth16Verifier", function () {
    it("accepts every fixture proof for its public inputs", async function () {
      const { verifier } = await loadFixture(deployFixture);
      for (const batch of fixture.batches) {
        const inputs = publicInputs(BigInt(batch.oldRoot), BigInt(batch.newRoot), batchOps(batch));
        expect(await verifier.verifyProof(batchProof(batch), inputs)).to.equal(true);
      }
    });

    it("rejects altered inputs, swapped proofs and non-canonical encodings", async function () {
      const { verifier } = await loadFixture(deployFixture);
      const [first, second] = fixture.batches;
      const inputs = publicInputs(BigInt(first.oldRoot), BigInt(first.newRoot), batchOps(first));
      const proof = batchProof(first);

      for (const i of [0, 1, 7, inputs.length - 1]) {
        const altered = [...inputs];
        altered[i] += 1n;
        expect(await verifier.verifyProof(proof, altered)).to.equal(false);
      }
      expect(await verifier.verifyProof(batchProof(second), inputs)).to.equal(false);

      const nonCanonical = [...proof];
      nonCanonical[0] += Q;
      expect(await verifier.verifyProof(nonCanonical, inputs)).to.equal(false);
    });
  });

  it("runs the full scenario: deposits, transfers, a withdrawal and its claim", async function () {
    const env = await loadFixture(deployFixture);
    const { rollup, token, bob, relayer } = env;
    expect(await rollup.stateRoot()).to.equal(BigInt(fixture.genesisRoot));

    for (const [i, batch] of fixture.batches.entries()) {
      await queueDeposits(env, batch);
      expect(await rollup.stateRoot()).to.equal(BigInt(batch.oldRoot));

      const tx = await rollup
        .connect(relayer)
        .submitBatch(batch.newRoot, batchOps(batch), batchProof(batch));
      const receipt = await tx.wait();
      await expect(tx)
        .to.emit(rollup, "BatchSubmitted")
        .withArgs(i, batch.oldRoot, batch.newRoot, batch.deposits.length);
      console.log(`      batch #${i + 1} accepted, gas used: ${receipt!.gasUsed}`);

      expect(await rollup.stateRoot()).to.equal(BigInt(batch.newRoot));
    }
    expect(await rollup.stateRoot()).to.equal(BigInt(fixture.finalRoot));
    expect(await rollup.pendingDepositCount()).to.equal(0n);

    // Funds held for L2 = final L2 balances; the withdrawal is claimable on L1.
    const l2Total = fixture.accounts.reduce((sum, a) => sum + BigInt(a.finalBalance), 0n);
    expect(await rollup.totalValueLocked()).to.equal(l2Total);
    const [withdrawal] = fixture.withdrawals;
    expect(withdrawal.recipient).to.equal(bob.address.toLowerCase());
    expect(await rollup.pendingWithdrawals(bob)).to.equal(BigInt(withdrawal.amount));

    const before = await token.balanceOf(bob);
    await rollup.connect(relayer).claimWithdrawal(bob);
    expect(await token.balanceOf(bob)).to.equal(before + BigInt(withdrawal.amount));
    expect(await token.balanceOf(rollup)).to.equal(l2Total);
  });

  it("rejects a batch whose posted data differs from what was proven", async function () {
    const env = await loadFixture(deployFixture);
    const [batch] = fixture.batches;
    await queueDeposits(env, batch);

    const ops = batchOps(batch);
    const transfer = ops.findIndex((op) => op.kind === 2);
    ops[transfer] = { ...ops[transfer], amount: ops[transfer].amount + 1n };
    await expect(
      env.rollup.submitBatch(batch.newRoot, ops, batchProof(batch)),
    ).to.be.revertedWithCustomError(env.rollup, "InvalidProof");

    await expect(
      env.rollup.submitBatch(BigInt(batch.newRoot) + 1n, batchOps(batch), batchProof(batch)),
    ).to.be.revertedWithCustomError(env.rollup, "InvalidProof");
  });

  it("rejects replaying a batch once the state has moved on", async function () {
    const env = await loadFixture(deployFixture);
    const [batch] = fixture.batches;
    await queueDeposits(env, batch);
    await env.rollup.submitBatch(batch.newRoot, batchOps(batch), batchProof(batch));

    // Queue identical deposits so the deposit checks pass; the proof is still
    // bound to the old state root.
    await queueDeposits(env, batch);
    await expect(
      env.rollup.submitBatch(batch.newRoot, batchOps(batch), batchProof(batch)),
    ).to.be.revertedWithCustomError(env.rollup, "InvalidProof");
  });
});
