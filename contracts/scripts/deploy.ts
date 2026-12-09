import { ethers } from "hardhat";

/**
 * Deploys the verifier and the rollup.
 *
 * Set TOKEN to bridge an existing ERC-20; otherwise a mintable test token is
 * deployed. The verifier embeds the *development* verifying key, so this is
 * for local networks and testnets only.
 */
async function main() {
  const [deployer] = await ethers.getSigners();
  console.log(`Deployer: ${deployer.address}`);

  let tokenAddress = process.env.TOKEN;
  if (!tokenAddress) {
    const token = await ethers.deployContract("MockERC20", ["Rollup Token", "RTK"]);
    await token.waitForDeployment();
    tokenAddress = await token.getAddress();
    console.log(`MockERC20:       ${tokenAddress}`);
  }

  const verifier = await ethers.deployContract("Groth16Verifier");
  await verifier.waitForDeployment();
  console.log(`Groth16Verifier: ${await verifier.getAddress()}`);

  const rollup = await ethers.deployContract("ZkRollup", [tokenAddress, verifier]);
  await rollup.waitForDeployment();
  console.log(`ZkRollup:        ${await rollup.getAddress()}`);
  console.log(`Genesis root:    0x${(await rollup.stateRoot()).toString(16).padStart(64, "0")}`);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
