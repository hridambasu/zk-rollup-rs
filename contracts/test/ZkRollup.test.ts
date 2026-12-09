import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { expect } from "chai";
import { MaxUint256, parseEther } from "ethers";
import { ethers } from "hardhat";

import {
  DUMMY_PROOF,
  KEYS,
  NOOP,
  OpKind,
  R,
  fixture,
  hashInputs,
  pad,
  publicInputs,
  type Op,
} from "./helpers";

/** Contract logic, with proof verification mocked out. */
describe("ZkRollup", function () {
  async function deployFixture() {
    const [deployer, alice, bob, relayer] = await ethers.getSigners();
    const token = await ethers.deployContract("MockERC20", ["Rollup Token", "RTK"]);
    const verifier = await ethers.deployContract("MockVerifier");
    const rollup = await ethers.deployContract("ZkRollup", [token, verifier]);
    for (const user of [alice, bob]) {
      await token.mint(user, parseEther("1000000"));
      await token.connect(user).approve(rollup, MaxUint256);
    }
    return { deployer, alice, bob, relayer, token, verifier, rollup };
  }

  const depositOp = (index: number, key: { x: bigint; y: bigint }, amount: bigint): Op => ({
    kind: OpKind.Deposit,
    a: BigInt(index),
    b: key.x,
    c: key.y,
    amount,
  });

  describe("deployment", function () {
    it("starts from the genesis root of the circuit", async function () {
      const { rollup, token, verifier } = await loadFixture(deployFixture);
      expect(await rollup.stateRoot()).to.equal(BigInt(fixture.genesisRoot));
      expect(await rollup.token()).to.equal(await token.getAddress());
      expect(await rollup.verifier()).to.equal(await verifier.getAddress());
    });
  });

  describe("deposits", function () {
    it("assigns account indices on first deposit and reuses them", async function () {
      const { rollup, token, alice, bob } = await loadFixture(deployFixture);

      await expect(rollup.connect(alice).deposit(KEYS.alice.x, KEYS.alice.y, 100n))
        .to.emit(rollup, "AccountRegistered")
        .withArgs(0, KEYS.alice.x, KEYS.alice.y)
        .and.to.emit(rollup, "DepositQueued")
        .withArgs(0, 0, alice.address, 100n);
      await expect(rollup.connect(bob).deposit(KEYS.bob.x, KEYS.bob.y, 50n))
        .to.emit(rollup, "AccountRegistered")
        .withArgs(1, KEYS.bob.x, KEYS.bob.y);
      // Anyone can top up an existing account; no new index is assigned.
      await expect(rollup.connect(bob).deposit(KEYS.alice.x, KEYS.alice.y, 25n))
        .to.emit(rollup, "DepositQueued")
        .withArgs(2, 0, bob.address, 25n)
        .and.not.to.emit(rollup, "AccountRegistered");

      expect(await rollup.accountCount()).to.equal(2n);
      expect(await rollup.depositCount()).to.equal(3n);
      expect(await rollup.pendingDepositCount()).to.equal(3n);
      expect(await rollup.totalValueLocked()).to.equal(175n);
      expect(await token.balanceOf(rollup)).to.equal(175n);
      expect(await rollup.accountIndexOf(KEYS.bob.x, KEYS.bob.y)).to.deep.equal([true, 1n]);
      expect(await rollup.accountIndexOf(1n, 2n)).to.deep.equal([false, 0n]);

      const queued = await rollup.getDeposit(2);
      expect(queued.pubKeyX).to.equal(KEYS.alice.x);
      expect(queued.accountIndex).to.equal(0n);
      expect(queued.amount).to.equal(25n);
    });

    it("rejects keys that are not valid BabyJubJub points", async function () {
      const { rollup, alice } = await loadFixture(deployFixture);
      const invalid: [bigint, bigint][] = [
        [1n, 1n], // off the curve
        [0n, 1n], // identity
        [KEYS.alice.x, KEYS.alice.y + 1n], // off the curve
        [KEYS.alice.x + R, KEYS.alice.y], // non-canonical
      ];
      for (const [x, y] of invalid) {
        await expect(rollup.connect(alice).deposit(x, y, 1n)).to.be.revertedWithCustomError(
          rollup,
          "InvalidPublicKey",
        );
      }
    });

    it("caps the value in custody at 2^128 - 1", async function () {
      const { rollup, token, alice } = await loadFixture(deployFixture);
      const max = 2n ** 128n - 1n;
      await token.mint(alice, max);
      await rollup.connect(alice).deposit(KEYS.alice.x, KEYS.alice.y, max - 10n);
      await expect(
        rollup.connect(alice).deposit(KEYS.alice.x, KEYS.alice.y, 11n),
      ).to.be.revertedWithCustomError(rollup, "DepositCapExceeded");
      await rollup.connect(alice).deposit(KEYS.alice.x, KEYS.alice.y, 10n);
    });

    it("rejects fee-on-transfer tokens", async function () {
      const { alice } = await loadFixture(deployFixture);
      const feeToken = await ethers.deployContract("FeeOnTransferERC20");
      const verifier = await ethers.deployContract("MockVerifier");
      const rollup = await ethers.deployContract("ZkRollup", [feeToken, verifier]);
      await feeToken.mint(alice, 1000n);
      await feeToken.connect(alice).approve(rollup, MaxUint256);
      await expect(
        rollup.connect(alice).deposit(KEYS.alice.x, KEYS.alice.y, 1000n),
      ).to.be.revertedWithCustomError(rollup, "UnsupportedToken");
    });
  });

  describe("batches", function () {
    async function withDepositsFixture() {
      const env = await deployFixture();
      await env.rollup.connect(env.alice).deposit(KEYS.alice.x, KEYS.alice.y, 100n);
      await env.rollup.connect(env.bob).deposit(KEYS.bob.x, KEYS.bob.y, 50n);
      return env;
    }

    it("verifies the proof against the stored root, new root and operations", async function () {
      const { rollup, verifier } = await loadFixture(withDepositsFixture);
      const genesis = BigInt(fixture.genesisRoot);
      const newRoot = 12345n;
      const ops = pad([
        depositOp(0, KEYS.alice, 100n),
        depositOp(1, KEYS.bob, 50n),
        { kind: OpKind.Transfer, a: 0n, b: 1n, c: 0n, amount: 10n },
      ]);
      await verifier.expectInputs(hashInputs(publicInputs(genesis, newRoot, ops)));

      // Any other claimed root changes the public inputs.
      await expect(
        rollup.submitBatch(newRoot + 1n, ops, DUMMY_PROOF),
      ).to.be.revertedWithCustomError(rollup, "InvalidProof");

      await expect(rollup.submitBatch(newRoot, ops, DUMMY_PROOF))
        .to.emit(rollup, "BatchSubmitted")
        .withArgs(0, genesis, newRoot, 2);
      expect(await rollup.stateRoot()).to.equal(newRoot);
      expect(await rollup.batchCount()).to.equal(1n);
      expect(await rollup.processedDeposits()).to.equal(2n);
      expect(await rollup.pendingDepositCount()).to.equal(0n);
    });

    it("consumes deposits strictly in queue order", async function () {
      const { rollup } = await loadFixture(withDepositsFixture);
      const outOfOrder = pad([depositOp(1, KEYS.bob, 50n)]);
      await expect(rollup.submitBatch(1n, outOfOrder, DUMMY_PROOF))
        .to.be.revertedWithCustomError(rollup, "DepositMismatch")
        .withArgs(0);

      await rollup.submitBatch(1n, pad([depositOp(0, KEYS.alice, 100n)]), DUMMY_PROOF);
      expect(await rollup.processedDeposits()).to.equal(1n);
      await rollup.submitBatch(2n, pad([NOOP, depositOp(1, KEYS.bob, 50n)]), DUMMY_PROOF);
      expect(await rollup.processedDeposits()).to.equal(2n);
    });

    it("rejects deposit slots that alter the queued deposit", async function () {
      const { rollup } = await loadFixture(withDepositsFixture);
      const altered: Op[] = [
        depositOp(0, KEYS.alice, 101n), // amount
        depositOp(1, KEYS.alice, 100n), // account index
        depositOp(0, KEYS.bob, 100n), // owner key
      ];
      for (const op of altered) {
        await expect(rollup.submitBatch(1n, pad([op]), DUMMY_PROOF))
          .to.be.revertedWithCustomError(rollup, "DepositMismatch")
          .withArgs(0);
      }
    });

    it("rejects batches that consume more deposits than are queued", async function () {
      const { rollup } = await loadFixture(withDepositsFixture);
      const ops = pad([
        depositOp(0, KEYS.alice, 100n),
        depositOp(1, KEYS.bob, 50n),
        depositOp(1, KEYS.bob, 50n),
      ]);
      await expect(rollup.submitBatch(1n, ops, DUMMY_PROOF))
        .to.be.revertedWithCustomError(rollup, "NoPendingDeposit")
        .withArgs(2);
    });

    it("rejects invalid proofs without changing state", async function () {
      const { rollup, verifier } = await loadFixture(withDepositsFixture);
      await verifier.setAccept(false);
      await expect(
        rollup.submitBatch(1n, pad([depositOp(0, KEYS.alice, 100n)]), DUMMY_PROOF),
      ).to.be.revertedWithCustomError(rollup, "InvalidProof");
      expect(await rollup.stateRoot()).to.equal(BigInt(fixture.genesisRoot));
      expect(await rollup.processedDeposits()).to.equal(0n);
    });
  });

  describe("withdrawals", function () {
    it("credits withdrawals and lets anyone push them to the recipient", async function () {
      const { rollup, token, alice, bob, relayer } = await loadFixture(deployFixture);
      await rollup.connect(alice).deposit(KEYS.alice.x, KEYS.alice.y, 100n);
      const withdraw: Op = {
        kind: OpKind.Withdraw,
        a: 0n,
        b: BigInt(bob.address),
        c: 0n,
        amount: 40n,
      };

      await expect(
        rollup.submitBatch(1n, pad([depositOp(0, KEYS.alice, 100n), withdraw]), DUMMY_PROOF),
      )
        .to.emit(rollup, "WithdrawalCredited")
        .withArgs(0, bob.address, 40n);
      expect(await rollup.pendingWithdrawals(bob)).to.equal(40n);
      expect(await rollup.totalValueLocked()).to.equal(60n);

      const before = await token.balanceOf(bob);
      await expect(rollup.connect(relayer).claimWithdrawal(bob))
        .to.emit(rollup, "WithdrawalClaimed")
        .withArgs(bob.address, 40n);
      expect(await token.balanceOf(bob)).to.equal(before + 40n);
      expect(await rollup.pendingWithdrawals(bob)).to.equal(0n);

      await expect(rollup.claimWithdrawal(bob)).to.be.revertedWithCustomError(
        rollup,
        "NothingToClaim",
      );
    });
  });
});
