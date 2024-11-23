//L1->L2
//tokendeposit()
//send data to L2 through oracle
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract BridgeL1 {
    address public token;
    address public oracle; // Oracle address for cross-layer communication
    mapping(address => uint256) public deposits;

    event TokenDeposited(address indexed user, uint256 amount, uint256 nonce);
    event TokenClaimed(address indexed user, uint256 amount);

    constructor(address _token, address _oracle) {
        token = _token;
        oracle = _oracle;
    }

    function deposit(uint256 amount) external {
        require(amount > 0, "Amount must be greater than 0");
        IERC20(token).transferFrom(msg.sender, address(this), amount);

        uint256 nonce = block.timestamp; // Simple nonce for demonstration
        deposits[msg.sender] += amount;
        emit TokenDeposited(msg.sender, amount, nonce);
    }

    function claim(uint256 amount, bytes32 proof) external {
        // Verify proof that user exited on L2
        require(verifyProof(msg.sender, amount, proof), "Invalid proof");
        IERC20(token).transfer(msg.sender, amount);
        emit TokenClaimed(msg.sender, amount);
    }

    function verifyProof(address user, uint256 amount, bytes32 proof) internal view returns (bool) {
        // Dummy implementation for simplicity, replace with real zk-proof verification
        return true;
    }
}
