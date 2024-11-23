const { ethers } = require("hardhat");
const { expect } = require("chai");

describe("ZK Rollup", function () {
  let token, bridgeL1, bridgeL2, rollup, user, other;

  beforeEach(async () => {
    const [deployer, userAccount, otherAccount] = await ethers.getSigners();
    user = userAccount;
    other = otherAccount;

    // Deploy ERC20 token
    const Token = await ethers.getContractFactory("Token");
    token = await Token.deploy();

    // Deploy Rollup contract
    const Rollup = await ethers.getContractFactory("Rollup");
    rollup = await Rollup.deploy(ethers.constants.HashZero, user.address);

    // Deploy BridgeL1 contract
    const BridgeL1 = await ethers.getContractFactory("BridgeL1");
    bridgeL1 = await BridgeL1.deploy(token.address, user.address);

    // Deploy BridgeL2 contract
    const BridgeL2 = await ethers.getContractFactory("BridgeL2");
    bridgeL2 = await BridgeL2.deploy(rollup.address);

    // Approve token transfers
    await token.connect(user).approve(bridgeL1.address, ethers.utils.parseEther("1000"));
  });

  it("should deposit tokens to L1 and notify L2", async () => {
    const amount = ethers.utils.parseEther("100");
    await bridgeL1.connect(user).deposit(amount);

    const userBalance = await token.balanceOf(user.address);
    expect(userBalance.toString()).to.equal(ethers.utils.parseEther("900").toString());
  });

  it("should process a valid state transition", async () => {
    // Simulate a valid zk-proof and state update
    const newRoot = ethers.utils.keccak256("0x1234");
    await rollup.connect(user).validateTx("0xproof", newRoot);

    const root = await rollup.stateTree();
    expect(root).to.equal(newRoot);
  });

  it("should allow exit and claim on L1", async () => {
    const amount = ethers.utils.parseEther("100");

    // User processes an exit transaction (off-chain zk-proof)
    await rollup.connect(user).processExit("0xproof", user.address, amount);

    // Claim tokens on L1
    await bridgeL1.connect(user).claim(amount, "0xproof");
    const userBalance = await token.balanceOf(user.address);
    expect(userBalance.toString()).to.equal(ethers.utils.parseEther("1000").toString());
  });
});
