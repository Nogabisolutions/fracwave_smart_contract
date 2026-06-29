// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";

/**
 * @title FracWaveRWA
 * @dev Standard RWA token with Multi-sig ready roles, gas-safe dividends, and basic blocklist
 */
contract FracWaveRWA is ERC20, AccessControl, ReentrancyGuard, Pausable {
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 public constant DISTRIBUTOR_ROLE = keccak256("DISTRIBUTOR_ROLE");
    bytes32 public constant COMPLIANCE_ROLE = keccak256("COMPLIANCE_ROLE");

    // Dividend tracking (Gas-Safe Math Pattern - No Loops!)
    uint256 public totalNairaDividendsPerToken;
    mapping(address => uint256) public lastNairaDividendsPerToken;
    mapping(address => uint256) public totalClaimedNaira;
    uint256 public totalNairaDistributed;

    // Simple Blocklist (For regulatory compliance/safety)
    mapping(address => bool) public isBlocked;

    // Events
    event DividendsRecorded(uint256 nairaAmount, uint256 timestamp);
    event DividendClaimed(address indexed user, uint256 nairaAmount);
    event AccountBlocked(address indexed account);
    event AccountUnblocked(address indexed account);

    error AccountIsBlocked();
    error RecipientIsBlocked();

    constructor(
        string memory name,
        string memory symbol,
        address admin
    ) ERC20(name, symbol) {
        require(admin != address(0), "Invalid admin address");
        
        // Set up roles (Admin gets all roles initially, then transfers to Multi-sig)
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ADMIN_ROLE, admin);
        _grantRole(MINTER_ROLE, admin);
        _grantRole(DISTRIBUTOR_ROLE, admin);
        _grantRole(COMPLIANCE_ROLE, admin);
    }

    // ==========================================
    // 🛑 SIMPLE COMPLIANCE (Blocklist)
    // ==========================================
    
    /**
     * @dev Block a wallet. Required if a user fails future KYC checks or is sanctioned.
     */
    function blockAccount(address account) external onlyRole(COMPLIANCE_ROLE) {
        isBlocked[account] = true;
        emit AccountBlocked(account);
    }

    function unblockAccount(address account) external onlyRole(COMPLIANCE_ROLE) {
        isBlocked[account] = false;
        emit AccountUnblocked(account);
    }

    // ==========================================
    // 💵 DIVIDEND TRACKING (Gas-Safe Pattern)
    // ==========================================

    /**
     * @dev Backend calls this to record a Naira dividend distribution.
     * Uses "Dividends Per Token" math so we NEVER have to loop through users.
     */
    function recordDividend(uint256 nairaAmount) 
        external 
        onlyRole(DISTRIBUTOR_ROLE) 
        whenNotPaused 
    {
        if (totalSupply() == 0) revert("No tokens minted");
        if (nairaAmount == 0) revert("Amount must be > 0");

        // Calculate how much Naira each token is owed (scaled by 1e18 for precision)
        totalNairaDividendsPerToken += (nairaAmount * 1e18) / totalSupply();
        totalNairaDistributed += nairaAmount;

        emit DividendsRecorded(nairaAmount, block.timestamp);
    }

    /**
     * @dev User calls this to see their unclaimed Naira dividend
     */
    function getClaimableDividend(address user) public view returns (uint256) {
        uint256 owedPerToken = totalNairaDividendsPerToken - lastNairaDividendsPerToken[user];
        return (owedPerToken * balanceOf(user)) / 1e18;
    }

    /**
     * @dev User claims dividend. Emits an event. Your backend listens to this 
     * event to process the actual Naira bank transfer off-chain.
     */
    function claimDividend() external nonReentrant whenNotPaused {
        if (isBlocked[msg.sender]) revert AccountIsBlocked();

        uint256 nairaOwed = getClaimableDividend(msg.sender);
        if (nairaOwed == 0) revert("No claimable dividend");

        // Update user's checkpoint BEFORE emitting event (Prevents reentrancy)
        lastNairaDividendsPerToken[msg.sender] = totalNairaDividendsPerToken;
        totalClaimedNaira[msg.sender] += nairaOwed;

        emit DividendClaimed(msg.sender, nairaOwed);
        // NOTE: No actual Naira is sent here. Your off-chain system catches this event 
        // and credits their Nigerian bank account.
    }

    // ==========================================
    // 🔒 CORE TOKEN LOGIC OVERRIDES
    // ==========================================

    /**
     * @dev Enforce blocklist on ALL transfers
     */
    function _update(address from, address to, uint256 value) internal override {
        if (isBlocked[from]) revert AccountIsBlocked();
        if (isBlocked[to]) revert RecipientIsBlocked();

        super._update(from, to, value);
    }

    function transfer(address to, uint256 amount) public override whenNotPaused returns (bool) {
        return super.transfer(to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) public override whenNotPaused returns (bool) {
        return super.transferFrom(from, to, amount);
    }

    // ==========================================
    // ⚙️ ADMIN & MINTING (Multi-sig Ready)
    // ==========================================

    /**
     * @dev Mints tokens. In your flow, the backend (MINTER_ROLE) calls this 
     * when a user deposits Naira to purchase tokens.
     */
    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) whenNotPaused {
        _mint(to, amount);
    }

    function pause() external onlyRole(ADMIN_ROLE) {
        _pause();
    }
    
    function unpause() external onlyRole(ADMIN_ROLE) {
        _unpause();
    }
}