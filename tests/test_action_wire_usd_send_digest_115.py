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




class UsdSendExactGateTests(unittest.TestCase):
    """Artifact-free exact-gate controls: respelled or malformed inputs are
    refused with ValueError while genuine producer shapes keep working."""

    def test_genuine_vector_and_words(self):
        self.assertEqual(
            evidence.make_vector()["final"]["digest"],
            "0x5f4ad47ff6a6f14e393ab0605191f836f96905dc62bdeaec47cd7c0f99d4e10b",
        )
        self.assertEqual(evidence.word_uint(1337), (1337).to_bytes(32, "big"))
        self.assertEqual(
            evidence.word_address("0x00000000000000000000000000000000000000a1"),
            bytes(12) + bytes.fromhex("00000000000000000000000000000000000000a1"),
        )
        secs = [{"name": ".text", "type": 1, "flags": 6, "address": 0x1000,
                 "offset": 0x100, "size": 0x40}]
        _, off = evidence._section_for_va(bytearray(0x200), secs, 0x1010, 6)
        self.assertEqual(off, 0x110)

    def test_respelled_words_refused(self):
        for bad in (True, 1.0, "1", None):
            with self.assertRaises(ValueError):
                evidence.word_uint(bad)
        for bad in ("00" * 20, "0x00 11" + "22" * 18, b"0x" + b"00" * 20, 123):
            with self.assertRaises(ValueError):
                evidence.word_address(bad)
        for bad in ("abc", bytearray(b"abc"), memoryview(b"abc"), 123):
            with self.assertRaises(ValueError):
                evidence.keccak256(bad)
        with self.assertRaises(ValueError):
            evidence.hex0(bytearray(b"\x01"))

    def test_vector_values_gated_exactly(self):
        genuine = evidence.make_vector()["values"]
        import copy

        def mutated(**kw):
            values = copy.deepcopy(genuine)
            values.update(kw)
            return values

        def mutated_domain(**kw):
            values = copy.deepcopy(genuine)
            values["domain"].update(kw)
            return values

        bad_values = [
            {},
            [],
            mutated(time=True),
            mutated(time=1700000000.0),
            mutated(hyperliquidChain=123),
            mutated(amount=b"1.25"),
            mutated(extra="x"),
            mutated_domain(chainId=True),
            mutated_domain(chainId=1337.0),
            mutated_domain(salt="0x" + "00 " * 32),
            mutated_domain(salt="00" * 32),
            mutated_domain(verifyingContract="00" * 20),
            mutated_domain(extra="x"),
        ]
        for bad in bad_values:
            with self.assertRaises(ValueError):
                evidence.make_vector(bad)

    def test_section_records_gated_exactly(self):
        secs = [{"name": ".text", "type": 1, "flags": 6, "address": 0x1000,
                 "offset": 0x100, "size": 0x40},
                {"name": ".rela.dyn", "type": 4, "flags": 2, "address": 0x2000,
                 "offset": 0x200, "size": 48}]
        data = bytearray(0x300)
        import struct

        struct.pack_into("<QQq", data, 0x200, 0x3000, 8, 0x1111)
        struct.pack_into("<QQq", data, 0x218, 0x3000, 8, 0x9999)
        with self.assertRaises(ValueError):  # duplicate RELATIVE slot
            evidence._relocations(bytes(data), secs)
        with self.assertRaises(ValueError):  # truncated table
            evidence._relocations(bytes(data[:0x210]), secs)
        with self.assertRaises(ValueError):  # float-respelled address
            evidence._section_for_va(bytes(data), [{**secs[0], "address": 4096.0}], 0x1010, 6)
        with self.assertRaises(ValueError):  # extra field
            evidence._section_for_va(bytes(data), [{**secs[0], "extra": 1}], 0x1010, 6)
        with self.assertRaises(ValueError):  # non-bool indirect flag
            evidence._check_call(bytes(data), secs, 0x1010, 0x2000, "yes")
        with self.assertRaises(ValueError):  # non-bytes target
            evidence.verify_target("not bytes")
        with self.assertRaises(ValueError):  # non-Path generate target
            evidence.generate("x", Path("/tmp"))


if __name__ == "__main__":
    unittest.main()
