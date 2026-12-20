"""#115 RLP flag-pair chain. Compare fresh objects, then perturb their ELF records."""
import json
from pathlib import Path
import runpy
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3907-rlp-flag-pair-rebuild"
V = runpy.run_path(str(PACKET / "verify.py"))


class RlpPairRebuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["elf"].load_target()
        work = ROOT / "work"
        work.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work) as out:
            cls.bodies = V["build"](Path(out))

    def test_registered_once_as_dependencies(self):
        placed, report = V["inspect"](self.image, self.bodies)
        self.assertEqual(placed, (PACKET / "placed.bin").read_bytes())
        V["verify_record"](report, (PACKET / "records.json").read_bytes())
        self.assertEqual(len(placed), 5964)
        shard = "research/byte-windows/dep-alloy-rlp-flag-pair.json"
        index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertEqual(index["shards"].count(shard), 1)
        windows = json.loads((ROOT / shard).read_bytes())["windows"]
        self.assertEqual([w["start"] for w in windows], list(V["NEW"]))
        for w, record in zip(windows, report["records"]):
            self.assertEqual(w["dependency"], "vendored-crates")
            self.assertEqual(w["source"]["offset"], record["offset"])
            self.assertEqual(w["end"] - w["start"], record["placed_equal"])
            self.assertEqual(w["source"]["body_sha256"], record["placed_sha256"])
            self.assertIsNone(w["relocations"])

    def test_legacy_rust_identity_across_builds(self):
        # The original Linux build and the GitHub runner used different
        # hashes for the same two U256 references. Keep both uses together.
        recorded = (PACKET / "records.json").read_bytes()
        report = json.loads(recorded)
        first, second = report["records"][0]["relocations"][:2]
        saved = first[5]
        self.assertEqual(saved, second[5])
        other = saved[:-17] + "fd15b8917d737a1aE"
        self.assertNotEqual(saved, other)
        first[5] = second[5] = other
        V["verify_record"](report, recorded)
        self.assertEqual(first[5], other)

        # Splitting one symbol or merging two independent instantiations
        # must fail, even if the type-erased paths are identical.
        second[5] = saved
        with self.assertRaisesRegex(ValueError, "Rust symbol sharing"):
            V["verify_record"](report, recorded)
        second[5] = other
        alternate = report["records"][-1]["relocations"][:2]
        self.assertNotEqual(alternate[0][5], saved)
        for field in alternate:
            field[5] = other
        with self.assertRaisesRegex(ValueError, "Rust symbol sharing"):
            V["verify_record"](report, recorded)

    def test_replay_keeps_other_evidence_exact(self):
        recorded = (PACKET / "records.json").read_bytes()
        for index, change in (
            (0, lambda s: s.replace("ruint", "wrong")),
            (0, lambda s: s[:-2] + "zE"),
            (0, lambda s: s + ".extra"),
            (2, lambda s: s + "_other"),
            (3, lambda s: s.upper()),
        ):
            with self.subTest(index=index):
                report = json.loads(recorded)
                row = report["records"][0]["relocations"][index]
                row[5] = change(row[5])
                with self.assertRaises(ValueError):
                    V["verify_record"](report, recorded)
        for col, bad in enumerate([97, 9, -8, "alt_word", "0x4fb3340"]):
            report = json.loads(recorded)
            report["records"][0]["relocations"][0][col] = bad
            with self.assertRaisesRegex(ValueError, "records.json differs"):
                V["verify_record"](report, recorded)

    def reject(self, va, pos, reason):
        obj, section = self.bodies[va]
        copy = bytearray(obj.data)
        copy[pos] ^= 1
        with self.assertRaisesRegex(ValueError, reason):
            V["compare"](self.image, va, V["elf"].Object(bytes(copy)), section)

    def test_complete_bodies(self):
        # The very last byte may be a relocation field, an instruction
        # operand or the displacement of a cold branch. None can be omitted.
        for va in V["NEW"]:
            obj, section = self.bodies[va]
            start = obj.sh[section][4]
            with self.subTest(va=hex(va)):
                self.reject(va, start, "placed bytes")
                self.reject(va, start + V["LENGTHS"][va] - 1, "placed bytes|relocation addend or field")

    def test_pair_edges(self):
        va = V["PAIR"]
        obj, section = self.bodies[va]
        first = obj.rela[section][4]
        self.reject(va, first + 8, "code relocation identity")
        self.reject(va, first + 16, "relocation addend or field")
        self.reject(va, obj.sh[section][4] + 97, "call site")
        # Redirect the first reader call to a real but wrong symbol.
        copy = bytearray(obj.data)
        memcpy = obj.relocations(section)[371][1]
        struct.pack_into("<I", copy, first + 12, memcpy)
        with self.assertRaisesRegex(ValueError, "code relocation identity"):
            V["compare"](self.image, va, V["elf"].Object(bytes(copy)), section)

    def test_literal_and_panic_location(self):
        for va, off, delta, reason in [(V["PAIR"], 614, 0, "boolean diagnostic"),
                                       (V["FIELDS"], 1791, 16, "compiler Location coordinates")]:
            obj, section = self.bodies[va]
            symbol = obj.relocations(section)[off][1]
            data = obj.syms[symbol][2]
            self.reject(va, obj.sh[data][4] + delta, reason)

    def test_unwind_and_cleanup(self):
        va = 0x2987130
        obj, section = self.bodies[va]
        eh, = [i for i in range(len(obj.sh)) if obj.section_name(i) == ".eh_frame"]
        field, = [at for at, rel in obj.relocations(eh).items()
                  if rel[0] == 2 and obj.place(rel) == (section, 0)]
        self.reject(va, obj.sh[eh][4] + field + 4, "unwind record")
        self.reject(va, obj.sh[section][4] + 1177, "call site")


if __name__ == "__main__":
    unittest.main()
