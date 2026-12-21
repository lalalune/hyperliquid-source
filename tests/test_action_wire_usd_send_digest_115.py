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

    def test_exact_spellings_only(self):
        # bool/int-subclass must not alias the uint64 time / uint256
        # chainId, a str subclass must not spell a string field, an
        # int/list must not hash as NUL padding / byte list, and an
        # empty mapping must not fall through to the default vector.
        class IntSub(int):
            pass

        class StrSub(str):
            pass

        values = evidence.make_vector()["values"]

        def mutated(**changes):
            out = {**values, "domain": dict(values["domain"])}
            for key, value in changes.items():
                if key.startswith("domain."):
                    out["domain"][key[7:]] = value
                else:
                    out[key] = value
            return out

        for bad in (True, IntSub(1), "1", 1.0, None):
            with self.assertRaises(ValueError):
                evidence.word_uint(bad)
        for bad in (3, [97, 98, 99], bytearray(b"abc"), "abc", None):
            with self.assertRaises(ValueError):
                evidence.keccak256(bad)
        with self.assertRaises(ValueError):
            evidence.word_address(StrSub("0x" + "00" * 20))
        with self.assertRaises(ValueError):
            evidence.hex0(bytearray(b"\x01"))
        for bad_values in (
            {},
            mutated(time=True),
            mutated(time=IntSub(1700000000)),
            mutated(**{"domain.chainId": True}),
            mutated(amount=StrSub("1.25")),
            mutated(destination=b"0xa1"),
            mutated(extra="x"),
            mutated(**{"domain.salt": StrSub("0x" + "00" * 32)}),
        ):
            with self.assertRaises(ValueError):
                evidence.make_vector(bad_values)
        # Exact spellings still digest to the pinned vector.
        self.assertEqual(
            evidence.make_vector(mutated())["final"]["digest"],
            "0x5f4ad47ff6a6f14e393ab0605191f836f96905dc62bdeaec47cd7c0f99d4e10b",
        )

    def test_canonical_hex_spelling_only(self):
        # bytes.fromhex() accepts embedded whitespace and a missing
        # 0x prefix, so spaced/unprefixed address and salt spellings
        # used to digest identically to the canonical fields.
        values = evidence.make_vector()["values"]

        def mutated(**changes):
            out = {**values, "domain": dict(values["domain"])}
            for key, value in changes.items():
                out["domain"][key[7:]] = value
            return out

        for bad in ("00 " * 20, "00\t" * 20, "00" * 20,
                    "0X" + "00" * 20, "0x" + "00" * 19,
                    "0x" + "00" * 21, "0x" + "0g" * 20):
            with self.assertRaises(ValueError):
                evidence.word_address(bad)
            with self.assertRaises(ValueError):
                evidence.make_vector(
                    mutated(**{"domain.verifyingContract": bad}))
        for bad in ("00 " * 32, "00" * 32, "0X" + "00" * 32,
                    "0x" + "00" * 31, "0x" + "00" * 33):
            with self.assertRaises(ValueError):
                evidence.make_vector(mutated(**{"domain.salt": bad}))
        # Canonical spellings (checksummed mixed case included)
        # still digest to the pinned vector.
        self.assertEqual(
            evidence.word_address("0x" + "aA" * 20),
            bytes(12) + bytes.fromhex("aa" * 20),
        )
        self.assertEqual(
            evidence.make_vector(mutated())["final"]["digest"],
            "0x5f4ad47ff6a6f14e393ab0605191f836f96905dc62bdeaec47cd7c0f99d4e10b",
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


class VectorExactFieldKeysTest(unittest.TestCase):
    def test_respelled_vector_and_domain_fields_refused(self):
        class Resp(str):
            pass

        values = evidence.make_vector()["values"]
        exact = {**values, "domain": dict(values["domain"])}
        self.assertEqual(
            evidence.make_vector(exact)["final"]["digest"],
            "0x5f4ad47ff6a6f14e393ab0605191f836f96905dc62bdeaec47cd7c0f99d4e10b",
        )
        for field in ("hyperliquidChain", "destination", "amount",
                      "time", "domain"):
            respelled = {Resp(k) if k == field else k: v
                         for k, v in exact.items()}
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.make_vector(respelled)
        for field in ("name", "version", "chainId",
                      "verifyingContract", "salt"):
            domain = {Resp(k) if k == field else k: v
                      for k, v in exact["domain"].items()}
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.make_vector({**exact, "domain": domain})


if __name__ == "__main__":
    unittest.main()
