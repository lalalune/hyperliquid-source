import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_usd_send_digest_115 as evidence
from elf_index import sections


class UsdSendDigestEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = ROOT / "artifacts/node/115/hl-node"
        cls.data = cls.target.read_bytes()

    def test_keccak_known_vectors(self):
        self.assertEqual(
            evidence.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            evidence.keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )

    def test_synthetic_vector_is_stable_and_mutation_sensitive(self):
        result = evidence.make_vector()
        self.assertEqual(result["action"]["typehash"], "0x" + evidence.EXPECTED_USD_SEND_TYPEHASH)
        self.assertEqual(result["final"]["digest"], "0x5f4ad47ff6a6f14e393ab0605191f836f96905dc62bdeaec47cd7c0f99d4e10b")
        self.assertEqual(len(bytes.fromhex(result["final"]["preimage"][2:])), 66)
        self.assertNotEqual(
            result["final"]["digest"],
            evidence.make_vector({**result["values"], "amount": "1.26"})["final"]["digest"],
        )

    def test_target_static_chain(self):
        result = evidence.verify_target(self.data)
        self.assertEqual(result["target_sha256"], evidence.DIGEST)
        self.assertEqual(result["fde_count"], 135313)
        self.assertEqual(result["relative_relocations"]["0x64ea890"], "0x43d2b20")
        self.assertEqual(result["relative_relocations"]["0x64ea898"], "0x43d3130")

    def test_wrong_target_digest_is_rejected(self):
        changed = bytearray(self.data)
        changed[0] ^= 1
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            evidence.verify_target(bytes(changed))

    def test_wrong_indirect_call_slot_is_rejected(self):
        changed = bytearray(self.data)
        secs = sections(changed)
        _, off = evidence._section_for_va(changed, secs, 0x44339EE, 6)
        changed[off + 2] ^= 1
        with self.assertRaisesRegex(ValueError, "call 0x44339ee targets"):
            evidence.verify_target(bytes(changed), check_digest=False)

    def test_wrong_relocation_target_is_rejected(self):
        changed = bytearray(self.data)
        secs = sections(changed)
        rela = next(s for s in secs if s["name"] == ".rela.dyn")
        for pos in range(rela["offset"], rela["offset"] + rela["size"], 24):
            offset = int.from_bytes(changed[pos:pos + 8], "little")
            if offset == 0x64EA890:
                changed[pos + 16] ^= 1
                break
        else:
            self.fail("expected message-hash relocation was not found")
        with self.assertRaisesRegex(ValueError, "relocation 0x64ea890"):
            evidence.verify_target(bytes(changed), check_digest=False)

    def test_wrong_prefix_is_rejected(self):
        changed = bytearray(self.data)
        secs = sections(changed)
        _, off = evidence._section_for_va(changed, secs, evidence.PREFIX_VA, 2)
        changed[off] ^= 1
        with self.assertRaisesRegex(ValueError, "final EIP-712 prefix differs"):
            evidence.verify_target(bytes(changed), check_digest=False)


class ExactRecordTests(unittest.TestCase):
    """Fixture-free exact-record gates for the UsdSend digest producer."""

    def setUp(self):
        self.err = getattr(evidence, "EvidenceError", None)
        self.assertIsNotNone(self.err, "EvidenceError gate is missing")

    def test_hash_and_word_inputs_are_exact(self):
        for bad in (3, True, [97, 98, 99], bytearray(b"abc"), "abc", None):
            with self.assertRaises(self.err):
                evidence.keccak256(bad)
        for bad in (True, 1.0, "1", None, [1]):
            with self.assertRaises(self.err):
                evidence.word_uint(bad)
        with self.assertRaises(ValueError):
            evidence.word_uint(1 << 256)
        for bad in (123, b"0x" + b"00" * 20, "0X" + "00" * 20,
                    "0x" + "00 " * 19 + "a1", "0x" + "00" * 19, "zz" * 20):
            with self.assertRaises(self.err):
                evidence.word_address(bad)
        for bad in (bytearray(b"\x01"), [1], "01", 1):
            with self.assertRaises(self.err):
                evidence.hex0(bad)
        # exact-record controls
        self.assertEqual(evidence.keccak256(b"abc").hex(),
                         "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        self.assertEqual(evidence.word_uint(1), bytes(31) + b"\x01")
        self.assertEqual(evidence.word_address("0x" + "00" * 19 + "a1"),
                         bytes(12) + bytes(19) + b"\xa1")
        self.assertEqual(evidence.hex0(b"\x01\xab"), "0x01ab")

    def test_vector_records_are_exact(self):
        base = evidence.make_vector()["values"]
        import copy
        for bad in ({}, [], "x", 0, True):
            with self.assertRaises(self.err):
                evidence.make_vector(bad)
        mutations = []
        v = copy.deepcopy(base); v["time"] = True; mutations.append(v)
        v = copy.deepcopy(base); v["time"] = 1.0; mutations.append(v)
        v = copy.deepcopy(base); v["domain"]["chainId"] = True; mutations.append(v)
        v = copy.deepcopy(base); v["hyperliquidChain"] = b"Testnet"; mutations.append(v)
        v = copy.deepcopy(base); v["amount"] = 1.25; mutations.append(v)
        v = copy.deepcopy(base); v["domain"]["salt"] = "0x" + "00 " * 32; mutations.append(v)
        v = copy.deepcopy(base); v["domain"]["verifyingContract"] = "0X" + "00" * 20; mutations.append(v)
        v = copy.deepcopy(base); del v["amount"]; mutations.append(v)
        v = copy.deepcopy(base); v["extra"] = 1; mutations.append(v)
        v = copy.deepcopy(base); v["domain"] = ["x"]; mutations.append(v)
        v = copy.deepcopy(base); v["domain"]["extra"] = 1; mutations.append(v)
        for bad in mutations:
            with self.assertRaises(self.err):
                evidence.make_vector(bad)
        # exact-record controls: default and mutated exact vectors still credit
        self.assertEqual(evidence.make_vector()["final"]["digest"],
                         "0x5f4ad47ff6a6f14e393ab0605191f836f96905dc62bdeaec47cd7c0f99d4e10b")
        v = copy.deepcopy(base); v["amount"] = "1.26"
        self.assertNotEqual(evidence.make_vector(v)["final"]["digest"],
                            evidence.make_vector()["final"]["digest"])
        # A destination without the 0x prefix is the same address
        # word, accepted deliberately: the address word matches the
        # prefixed form, while the digest still differs because the
        # destination string itself is hashed into the vector.
        bare = copy.deepcopy(base); bare["destination"] = base["destination"][2:]
        self.assertEqual(evidence.word_address(bare["destination"]),
                         evidence.word_address(base["destination"]))
        self.assertNotEqual(evidence.make_vector(bare)["final"]["digest"],
                            evidence.make_vector()["final"]["digest"])
        with self.assertRaises(ValueError):
            v = copy.deepcopy(base); v["time"] = 1 << 64
            evidence.make_vector(v)

    def test_section_and_call_records_are_exact(self):
        secs = [{"name": ".text", "type": 1, "address": 0, "size": 0x1000, "offset": 0x40}]
        data = bytes(0x1100)
        for va, size in ((16.0, 6), (True, 6), (16, True), (16, 6.0), ("16", 6), (16, -1)):
            with self.assertRaises(self.err):
                evidence._section_for_va(data, secs, va, size)
        bad_secs = [
            [{"name": ".text", "type": True, "address": 0, "size": 0x1000, "offset": 0x40}],
            [{"name": ".text", "type": 1, "address": 0.0, "size": 0x1000, "offset": 0x40}],
            [{"name": ".text", "type": 1, "address": 0, "size": 0x1000}],
            [{"name": ".text", "type": 1, "address": 0, "size": 0x1000, "offset": 0x40, "extra": 1}],
            [{"name": b".text", "type": 1, "address": 0, "size": 0x1000, "offset": 0x40}],
            "not-a-list",
            [".text"],
        ]
        for bad in bad_secs:
            with self.assertRaises(self.err):
                evidence._section_for_va(data, bad, 16, 6)
        with self.assertRaises(self.err):
            evidence._section_for_va(123, secs, 16, 6)
        with self.assertRaises(self.err):
            evidence._check_call(data, secs, 16, 22, "x")
        with self.assertRaises(self.err):
            evidence._check_call(data, secs, 16.0, 22, True)
        with self.assertRaises(self.err):
            evidence._relocations(123, secs)
        with self.assertRaises(self.err):
            evidence._fde_snapshot([{"start": 0, "end": 1, "section": ".text", "extra": 1}])
        with self.assertRaises(self.err):
            evidence._fde_snapshot([{"start": 0, "end": 1}])
        self.assertEqual(evidence._fde_snapshot([{"start": 0, "end": 1, "section": ".text"}]),
                         [{"start": 0, "end": 1, "section": ".text"}])
        # exact-record controls
        sec, off = evidence._section_for_va(data, secs, 16, 6)
        self.assertEqual(off, 0x40 + 16)
        sec, off = evidence._section_for_va(bytearray(data), secs, 16, 6)
        self.assertEqual(off, 0x40 + 16)

    def test_target_and_permutation_records_are_exact(self):
        for bad in (123, "abc", [1], bytearray(b"x"), None):
            with self.assertRaises(self.err):
                evidence.verify_target(bad)
        with self.assertRaises(self.err):
            evidence.verify_target(b"x", check_digest="x")
        with self.assertRaises(self.err):
            evidence.verify_target(b"x", check_digest=1)
        for value, count in ((-1, 1), (1, True), (5, 64), (1.0, 1), (1 << 64, 1), (1, -1)):
            with self.assertRaises(self.err):
                evidence._rol(value, count)
        for bad_state in ([0] * 24, [True] * 25, [0.0] * 25, tuple([0] * 25), "x"):
            with self.assertRaises(self.err):
                evidence._permutation(bad_state)
        with self.assertRaises(self.err):
            evidence.generate("target", "out")
        # exact-record controls
        self.assertEqual(evidence._rol(1, 1), 2)
        self.assertEqual(evidence._rol(5, 0), 5)
        state = [0] * 25
        evidence._permutation(state)
        self.assertTrue(any(state))

    def test_wrong_reconstructions_diverge(self):
        # Masking / aliasing reconstructions credit spellings the fixed
        # producer refuses; exact records keep the pinned outcomes.
        with self.assertRaises(self.err):
            evidence.keccak256(3)  # int-as-zero-bytes reconstruction
        with self.assertRaises(self.err):
            evidence.make_vector({})  # falsy-default reconstruction
        with self.assertRaises(self.err):
            evidence._rol(-1, 1)  # masking reconstruction
        base = evidence.make_vector()["values"]
        import copy
        v = copy.deepcopy(base); v["time"] = True
        with self.assertRaises(self.err):
            evidence.make_vector(v)  # bool-as-one reconstruction
        # pinned arms unchanged
        self.assertEqual(evidence.keccak256(b"").hex(),
                         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(evidence.make_vector()["action"]["typehash"],
                         "0x" + evidence.EXPECTED_USD_SEND_TYPEHASH)


if __name__ == "__main__":
    unittest.main()
