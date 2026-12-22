// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

import {Test, stdJson} from "forge-std/Test.sol";
import {IERC20Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";
import {IRiscZeroVerifier, VerificationFailed} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";
import {RiscZeroMockVerifier, SelectorMismatch} from "risc0-ethereum/contracts/src/test/RiscZeroMockVerifier.sol";
import {IZKTokenTransfer} from "../interfaces/IZKTokenTransfer.sol";
import {ZKERC20} from "../src/ZKERC20.sol";
import {JoinSplitPublicJournal} from "../src/types/JournalWitness.sol";
import {errors} from "../src/types/Error.sol";

contract ZKERC20Test is Test {
    using stdJson for string;

    string private constant VECTORS_PATH = "../test-vectors/parity_vectors.json";
    bytes32 private constant IMAGE_ID = bytes32(uint256(0x123456789abcdef));
    uint256 private constant MAX_ROOTS = 32;

    RiscZeroMockVerifier private verifier;
    ZKERC20 private zkERC20;

    address private alice = makeAddr("alice");
    address private bob = makeAddr("bob");
    address private relayer = makeAddr("relayer");

    function setUp() public {
        verifier = new RiscZeroMockVerifier(bytes4(0));
        zkERC20 = new ZKERC20("zkToken", "ZKT", 10_00_000, MAX_ROOTS, IMAGE_ID, verifier);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _computeCommitment(address token, address owner, bytes32 salt, uint128 amount)
        private
        pure
        returns (bytes32)
    {
        return sha256(abi.encodePacked("zk_erc20_note", token, owner, salt, amount));
    }

    function _hashPair(bytes32 left, bytes32 right) private pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x01), left, right));
    }

    function _makeNote(bytes32 commitment, bytes memory cipherText)
        private
        pure
        returns (IZKTokenTransfer.EncryptedNoteData memory)
    {
        return IZKTokenTransfer.EncryptedNoteData({
            encrypted_amount: abi.encodePacked("enc", commitment), note_commitment: commitment, cipher_text: cipherText
        });
    }

    function _shieldFor(address user, bytes32 salt, uint128 amount)
        private
        returns (bytes32 commitment, IZKTokenTransfer.EncryptedNoteData memory noteData)
    {
        deal(address(zkERC20), user, zkERC20.balanceOf(user) + amount);
        commitment = _computeCommitment(address(zkERC20), user, salt, amount);
        noteData = _makeNote(commitment, abi.encodePacked("mlkem_ct_", salt));

        vm.prank(user);
        zkERC20.shield(salt, amount, noteData);
    }

    function _proveJournal(JoinSplitPublicJournal memory publicJournal)
        private
        view
        returns (bytes memory seal, bytes memory journal)
    {
        journal = abi.encode(publicJournal);
        seal = verifier.mockProve(IMAGE_ID, sha256(journal)).seal;
    }

    // -------------------------------------------------------------------------
    // Constructor Tests
    // -------------------------------------------------------------------------

    function test_constructorSetsImmutablesAndMetadata() public view {
        assertEq(zkERC20.name(), "zkToken");
        assertEq(zkERC20.symbol(), "ZKT");
        assertEq(zkERC20.IMAGE_ID(), IMAGE_ID);
        assertEq(address(zkERC20.VERIFIER()), address(verifier));
        assertEq(zkERC20.commitment_count(), 0);
        assertEq(zkERC20.current_merkle_root(), bytes32(0));
        assertEq(zkERC20.total_shielded_supply(), 0);
    }

    function test_constructorRevertsOnZeroMaxRoots() public {
        vm.expectRevert(errors.InvalidMaxRoots.selector);
        new ZKERC20("zkToken", "ZKT", 10_00_000, 0, IMAGE_ID, verifier);
    }

    function test_constructorRevertsOnZeroImageId() public {
        vm.expectRevert(errors.InvalidImageId.selector);
        new ZKERC20("zkToken", "ZKT", 10_00_000, MAX_ROOTS, bytes32(0), verifier);
    }

    function test_constructorRevertsOnZeroVerifier() public {
        vm.expectRevert(errors.InvalidVerifierAddress.selector);
        new ZKERC20("zkToken", "ZKT", 10_00_000, MAX_ROOTS, IMAGE_ID, IRiscZeroVerifier(address(0)));
    }

    // -------------------------------------------------------------------------
    // Rust <-> Solidity Parity Tests
    // Shared source of truth: `test-vectors/parity_vectors.json`
    // -------------------------------------------------------------------------

    function test_noteCommitmentMatchesRustCore() public {
        string memory json = vm.readFile(VECTORS_PATH);
        address fixedToken = json.readAddress(".note_commitment.token");
        address fixedOwner = json.readAddress(".note_commitment.owner");
        bytes32 fixedSalt = json.readBytes32(".note_commitment.salt");
        uint128 fixedAmount = uint128(json.readUint(".note_commitment.amount"));
        bytes32 expectedRustCommitment = json.readBytes32(".note_commitment.expected_commitment");

        deployCodeTo(
            "ZKERC20.sol:ZKERC20", abi.encode("zkToken", "ZKT", 10_00_000, MAX_ROOTS, IMAGE_ID, verifier), fixedToken
        );
        ZKERC20 deployed = ZKERC20(fixedToken);
        deal(fixedToken, fixedOwner, fixedAmount);

        IZKTokenTransfer.EncryptedNoteData memory note = _makeNote(expectedRustCommitment, hex"cafe");

        vm.prank(fixedOwner);
        deployed.shield(fixedSalt, fixedAmount, note);

        assertEq(deployed.current_merkle_root(), expectedRustCommitment);
        assertEq(deployed.commitment_count(), 1);
    }

    function test_journalAbiEncodeMatchesRustAlloySolTypes() public view {
        string memory json = vm.readFile(VECTORS_PATH);
        bytes32[] memory nullifiers = json.readBytes32Array(".journal.input_nullifiers");
        bytes32[] memory commitments = json.readBytes32Array(".journal.output_commitments");

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: json.readAddress(".journal.token_address"),
            merkle_root: json.readBytes32(".journal.merkle_root"),
            input_nullifiers: [nullifiers[0], nullifiers[1]],
            output_commitments: [commitments[0], commitments[1]],
            public_unshielded_amount: uint128(json.readUint(".journal.public_unshielded_amount")),
            public_recipient: json.readAddress(".journal.public_recipient"),
            relayer: json.readAddress(".journal.relayer"),
            relayer_fee: uint128(json.readUint(".journal.relayer_fee"))
        });

        bytes memory encoded = abi.encode(publicJournal);
        assertEq(encoded.length, json.readUint(".journal.expected_abi_length"));
        assertEq(sha256(encoded), json.readBytes32(".journal.expected_sha256"));
    }

    function test_merkleRootParityAcrossShieldAndProcessTransfer() public {
        // Insert 2 leaves via shield() and 2 leaves via process_transfer() -> 4 leaves total
        (bytes32 c0,) = _shieldFor(alice, keccak256("s0"), 100);
        assertEq(zkERC20.current_merkle_root(), c0);

        (bytes32 c1,) = _shieldFor(alice, keccak256("s1"), 200);
        bytes32 expectedRootAfter2 = _hashPair(c0, c1);
        assertEq(zkERC20.current_merkle_root(), expectedRootAfter2);

        bytes32 c2 = keccak256("out_c2");
        bytes32 c3 = keccak256("out_c3");

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: expectedRootAfter2,
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [c2, c3],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);

        zkERC20.process_transfer(seal, journal, [_makeNote(c2, hex"02"), _makeNote(c3, hex"03")]);

        bytes32 expectedRootAfter4 = _hashPair(_hashPair(c0, c1), _hashPair(c2, c3));
        assertEq(zkERC20.current_merkle_root(), expectedRootAfter4);
        assertEq(zkERC20.commitment_count(), 4);
    }

    // -------------------------------------------------------------------------
    // Shield Tests (Positive & Negative)
    // -------------------------------------------------------------------------

    function test_shieldPositiveEmitsEventsAndEscrowsTokens() public {
        deal(address(zkERC20), alice, 1_000);
        bytes32 salt = keccak256("alice_salt");
        uint128 amount = 400;
        bytes32 commitment = _computeCommitment(address(zkERC20), alice, salt, amount);
        IZKTokenTransfer.EncryptedNoteData memory note = _makeNote(commitment, hex"aabbcc");

        vm.expectEmit(true, true, false, false, address(zkERC20));
        emit IZKTokenTransfer.CommitmentInserted(0, commitment);
        vm.expectEmit(false, false, false, true, address(zkERC20));
        emit IZKTokenTransfer.EncryptedNoteEvent(note);

        vm.prank(alice);
        zkERC20.shield(salt, amount, note);

        assertEq(zkERC20.balanceOf(alice), 600);
        assertEq(zkERC20.balanceOf(address(zkERC20)), 400);
        assertEq(zkERC20.total_shielded_supply(), 400);
        assertEq(zkERC20.commitment_count(), 1);
        assertEq(zkERC20.current_merkle_root(), commitment);
        assertTrue(zkERC20.is_known_root(commitment));
    }

    function test_shieldRevertsOnZeroAmount() public {
        deal(address(zkERC20), alice, 1_000);
        bytes32 salt = keccak256("zero");
        bytes32 commitment = _computeCommitment(address(zkERC20), alice, salt, 0);

        vm.prank(alice);
        vm.expectRevert(errors.ZeroShieldAmount.selector);
        zkERC20.shield(salt, 0, _makeNote(commitment, hex"01"));
    }

    function test_shieldRevertsOnInsufficientBalance() public {
        deal(address(zkERC20), alice, 50);
        bytes32 salt = keccak256("too_much");
        bytes32 commitment = _computeCommitment(address(zkERC20), alice, salt, 100);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC20Errors.ERC20InsufficientBalance.selector, alice, 50, 100));
        zkERC20.shield(salt, 100, _makeNote(commitment, hex"01"));
    }

    function test_shieldRevertsOnCommitmentMismatch() public {
        deal(address(zkERC20), alice, 500);
        bytes32 salt = keccak256("salt");
        bytes32 expectedCommitment = _computeCommitment(address(zkERC20), alice, salt, 500);
        bytes32 wrongCommitment = keccak256("wrong");

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(errors.NoteCommitmentMismatch.selector, expectedCommitment, wrongCommitment)
        );
        zkERC20.shield(salt, 500, _makeNote(wrongCommitment, hex"01"));
    }

    // -------------------------------------------------------------------------
    // Process Transfer Positive Tests
    // -------------------------------------------------------------------------

    function test_processTransferPurePrivate() public {
        _shieldFor(alice, keccak256("s0"), 500);
        bytes32 rootBefore = zkERC20.current_merkle_root();

        bytes32 n0 = keccak256("nullifier_0");
        bytes32 n1 = keccak256("nullifier_1");
        bytes32 out0 = keccak256("out_0");
        bytes32 out1 = keccak256("out_1");

        IZKTokenTransfer.EncryptedNoteData[2] memory notes = [_makeNote(out0, hex"1111"), _makeNote(out1, hex"2222")];

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: rootBefore,
            input_nullifiers: [n0, n1],
            output_commitments: [out0, out1],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);

        vm.expectEmit(true, true, false, false, address(zkERC20));
        emit IZKTokenTransfer.CommitmentInserted(1, out0);
        vm.expectEmit(true, true, false, false, address(zkERC20));
        emit IZKTokenTransfer.CommitmentInserted(2, out1);
        vm.expectEmit(false, false, false, true, address(zkERC20));
        emit IZKTokenTransfer.EncryptedNoteEvent(notes[0]);
        vm.expectEmit(false, false, false, true, address(zkERC20));
        emit IZKTokenTransfer.EncryptedNoteEvent(notes[1]);

        zkERC20.process_transfer(seal, journal, notes);

        assertTrue(zkERC20.is_nullifier_spent(n0));
        assertTrue(zkERC20.is_nullifier_spent(n1));
        assertEq(zkERC20.commitment_count(), 3);
        assertEq(zkERC20.total_shielded_supply(), 500);
        assertTrue(zkERC20.is_known_root(zkERC20.current_merkle_root()));
    }

    function test_processTransferWithUnshieldAndRelayerFee() public {
        _shieldFor(alice, keccak256("s0"), 1_000);
        bytes32 root = zkERC20.current_merkle_root();

        bytes32 out0 = keccak256("out_0");
        bytes32 out1 = keccak256("out_1");
        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: root,
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 300,
            public_recipient: bob,
            relayer: relayer,
            relayer_fee: 25
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);

        vm.prank(relayer);
        zkERC20.process_transfer(seal, journal, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);

        assertEq(zkERC20.balanceOf(bob), 300);
        assertEq(zkERC20.balanceOf(relayer), 25);
        assertEq(zkERC20.total_shielded_supply(), 675);
    }

    function test_processTransferSucceedsAgainstHistoricalRoot() public {
        _shieldFor(alice, keccak256("alice_s"), 500);
        bytes32 historicalRoot = zkERC20.current_merkle_root();

        // Bob shields afterwards, advancing the latest root while Alice's proof is in flight
        _shieldFor(bob, keccak256("bob_s"), 200);
        assertNotEq(zkERC20.current_merkle_root(), historicalRoot);
        assertTrue(zkERC20.is_known_root(historicalRoot));

        bytes32 out0 = keccak256("out_0");
        bytes32 out1 = keccak256("out_1");
        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: historicalRoot,
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 100,
            public_recipient: alice,
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);

        zkERC20.process_transfer(seal, journal, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);
        assertEq(zkERC20.balanceOf(alice), 100);
    }

    // -------------------------------------------------------------------------
    // Root History Ring Buffer Tests
    // -------------------------------------------------------------------------

    function test_rootHistoryRingBufferEvictsOldestRoot() public {
        ZKERC20 smallHistory = new ZKERC20("zkSmall", "ZKS", 10_00_000, 3, IMAGE_ID, verifier);
        deal(address(smallHistory), alice, 1_000);

        bytes32[4] memory roots;
        for (uint256 i = 0; i < 4; ++i) {
            bytes32 salt = keccak256(abi.encodePacked("salt", i));
            bytes32 c = _computeCommitment(address(smallHistory), alice, salt, 100);
            vm.prank(alice);
            smallHistory.shield(salt, 100, _makeNote(c, hex"01"));
            roots[i] = smallHistory.current_merkle_root();
        }

        // With maxRootsAllowed = 3, root[0] must be evicted while roots[1..3] remain valid
        assertFalse(smallHistory.is_known_root(roots[0]));
        assertTrue(smallHistory.is_known_root(roots[1]));
        assertTrue(smallHistory.is_known_root(roots[2]));
        assertTrue(smallHistory.is_known_root(roots[3]));

        // Spending against evicted roots[0] must revert
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");
        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(smallHistory),
            merkle_root: roots[0],
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);

        vm.expectRevert(abi.encodeWithSelector(errors.UnknownMerkleRoot.selector, roots[0]));
        smallHistory.process_transfer(seal, journal, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);
    }

    function test_rootHistoryMaxRootsOneKeepsLatestRootValid() public {
        ZKERC20 singleRoot = new ZKERC20("zkOne", "ZK1", 10_00_000, 1, IMAGE_ID, verifier);
        deal(address(singleRoot), alice, 500);

        bytes32 salt0 = keccak256("s0");
        bytes32 c0 = _computeCommitment(address(singleRoot), alice, salt0, 100);
        vm.prank(alice);
        singleRoot.shield(salt0, 100, _makeNote(c0, hex"01"));
        bytes32 r0 = singleRoot.current_merkle_root();
        assertTrue(singleRoot.is_known_root(r0));

        bytes32 salt1 = keccak256("s1");
        bytes32 c1 = _computeCommitment(address(singleRoot), alice, salt1, 100);
        vm.prank(alice);
        singleRoot.shield(salt1, 100, _makeNote(c1, hex"02"));
        bytes32 r1 = singleRoot.current_merkle_root();

        assertFalse(singleRoot.is_known_root(r0));
        assertTrue(singleRoot.is_known_root(r1));
    }

    // -------------------------------------------------------------------------
    // Process Transfer Negative / Attack Tests
    // -------------------------------------------------------------------------

    function test_processTransferRevertsOnTamperedJournal() public {
        _shieldFor(alice, keccak256("s0"), 500);
        bytes32 root = zkERC20.current_merkle_root();
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: root,
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 100,
            public_recipient: bob,
            relayer: relayer,
            relayer_fee: 10
        });
        (bytes memory seal,) = _proveJournal(publicJournal);

        // Relayer tampers with relayer_fee after proof generation
        publicJournal.relayer_fee = 100;
        bytes memory tamperedJournal = abi.encode(publicJournal);

        vm.expectRevert(VerificationFailed.selector);
        zkERC20.process_transfer(seal, tamperedJournal, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);
    }

    function test_processTransferRevertsOnWrongImageId() public {
        _shieldFor(alice, keccak256("s0"), 500);
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: zkERC20.current_merkle_root(),
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        bytes memory journal = abi.encode(publicJournal);
        bytes memory wrongImageSeal = verifier.mockProve(keccak256("wrong_image_id"), sha256(journal)).seal;

        vm.expectRevert(VerificationFailed.selector);
        zkERC20.process_transfer(wrongImageSeal, journal, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);
    }

    function test_processTransferRevertsOnWrongSelector() public {
        _shieldFor(alice, keccak256("s0"), 500);
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: zkERC20.current_merkle_root(),
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        bytes memory journal = abi.encode(publicJournal);

        RiscZeroMockVerifier otherVerifier = new RiscZeroMockVerifier(bytes4(0xdeadbeef));
        bytes memory wrongSelectorSeal = otherVerifier.mockProve(IMAGE_ID, sha256(journal)).seal;

        vm.expectRevert(abi.encodeWithSelector(SelectorMismatch.selector, bytes4(0xdeadbeef), bytes4(0)));
        zkERC20.process_transfer(wrongSelectorSeal, journal, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);
    }

    function test_processTransferRevertsOnWrongTokenAddress() public {
        _shieldFor(alice, keccak256("s0"), 500);
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");

        address otherToken = makeAddr("otherToken");
        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: otherToken,
            merkle_root: zkERC20.current_merkle_root(),
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);

        vm.expectRevert(abi.encodeWithSelector(errors.InvalidTokenAddress.selector, otherToken, address(zkERC20)));
        zkERC20.process_transfer(seal, journal, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);
    }

    function test_processTransferRevertsOnUnknownRoot() public {
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: bytes32(0),
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);

        vm.expectRevert(abi.encodeWithSelector(errors.UnknownMerkleRoot.selector, bytes32(0)));
        zkERC20.process_transfer(seal, journal, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);
    }

    function test_processTransferRevertsOnDuplicateInputNullifiers() public {
        _shieldFor(alice, keccak256("s0"), 500);
        bytes32 dupNullifier = keccak256("same_nullifier");
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: zkERC20.current_merkle_root(),
            input_nullifiers: [dupNullifier, dupNullifier],
            output_commitments: [out0, out1],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);

        vm.expectRevert(abi.encodeWithSelector(errors.DuplicateNullifier.selector, dupNullifier));
        zkERC20.process_transfer(seal, journal, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);
    }

    function test_processTransferRevertsOnReplayAttack() public {
        _shieldFor(alice, keccak256("s0"), 500);
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");
        bytes32 n0 = keccak256("n0");

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: zkERC20.current_merkle_root(),
            input_nullifiers: [n0, keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 100,
            public_recipient: bob,
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);
        IZKTokenTransfer.EncryptedNoteData[2] memory notes = [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")];

        zkERC20.process_transfer(seal, journal, notes);

        // Replaying the exact same proof & journal must revert
        vm.expectRevert(abi.encodeWithSelector(errors.NullifierAlreadySpent.selector, n0));
        zkERC20.process_transfer(seal, journal, notes);
    }

    function test_processTransferRevertsOnDoubleSpendWithFreshRoot() public {
        _shieldFor(alice, keccak256("s0"), 500);
        bytes32 spentNullifier = keccak256("spent_n");
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");

        JoinSplitPublicJournal memory firstJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: zkERC20.current_merkle_root(),
            input_nullifiers: [spentNullifier, keccak256("other_n")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal1, bytes memory journal1) = _proveJournal(firstJournal);
        zkERC20.process_transfer(seal1, journal1, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);

        // Second proof uses the fresh root and a new second nullifier, but reuses `spentNullifier` in slot 1
        bytes32 out2 = keccak256("out2");
        bytes32 out3 = keccak256("out3");
        JoinSplitPublicJournal memory secondJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: zkERC20.current_merkle_root(),
            input_nullifiers: [keccak256("fresh_n"), spentNullifier],
            output_commitments: [out2, out3],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal2, bytes memory journal2) = _proveJournal(secondJournal);

        vm.expectRevert(abi.encodeWithSelector(errors.NullifierAlreadySpent.selector, spentNullifier));
        zkERC20.process_transfer(seal2, journal2, [_makeNote(out2, hex"03"), _makeNote(out3, hex"04")]);
    }

    function test_processTransferRevertsOnOutputCommitmentMismatch() public {
        _shieldFor(alice, keccak256("s0"), 500);
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: zkERC20.current_merkle_root(),
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);

        // Mismatch in output slot 0
        bytes32 wrong0 = keccak256("wrong0");
        vm.expectRevert(abi.encodeWithSelector(errors.NoteCommitmentMismatch.selector, out0, wrong0));
        zkERC20.process_transfer(seal, journal, [_makeNote(wrong0, hex"01"), _makeNote(out1, hex"02")]);

        // Mismatch in output slot 1
        bytes32 wrong1 = keccak256("wrong1");
        vm.expectRevert(abi.encodeWithSelector(errors.NoteCommitmentMismatch.selector, out1, wrong1));
        zkERC20.process_transfer(seal, journal, [_makeNote(out0, hex"01"), _makeNote(wrong1, hex"02")]);
    }

    function test_processTransferRevertsOnZeroRecipientWithPositiveUnshield() public {
        _shieldFor(alice, keccak256("s0"), 500);
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: zkERC20.current_merkle_root(),
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 100,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 0
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);

        vm.expectRevert(abi.encodeWithSelector(IERC20Errors.ERC20InvalidReceiver.selector, address(0)));
        zkERC20.process_transfer(seal, journal, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);
    }

    function test_processTransferRevertsOnZeroRelayerWithPositiveFee() public {
        _shieldFor(alice, keccak256("s0"), 500);
        bytes32 out0 = keccak256("out0");
        bytes32 out1 = keccak256("out1");

        JoinSplitPublicJournal memory publicJournal = JoinSplitPublicJournal({
            token_address: address(zkERC20),
            merkle_root: zkERC20.current_merkle_root(),
            input_nullifiers: [keccak256("n0"), keccak256("n1")],
            output_commitments: [out0, out1],
            public_unshielded_amount: 0,
            public_recipient: address(0),
            relayer: address(0),
            relayer_fee: 10
        });
        (bytes memory seal, bytes memory journal) = _proveJournal(publicJournal);

        vm.expectRevert(abi.encodeWithSelector(IERC20Errors.ERC20InvalidReceiver.selector, address(0)));
        zkERC20.process_transfer(seal, journal, [_makeNote(out0, hex"01"), _makeNote(out1, hex"02")]);
    }
}
