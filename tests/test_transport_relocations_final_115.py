"""RE-012 #3911: the last transport relocation fields, and the engine that fills and audits them."""
import contextlib
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3911-transport-relocations-final"
REL = PACKET.relative_to(ROOT).as_posix()
ENGINE = ROOT / "research/work-items/RE-001-node115-relocation-engine"
sys.path[:0] = [str(ENGINE), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


class EngineRules(unittest.TestCase):
    def test_relaxations_agree_with_the_registry_comparison(self):
        for source, name, kind in (("488b05", "gottpoff-ie-le", 22), ("4c8b25", "gottpoff-ie-le", 22), ("480305", "gottpoff-ie-le", 22),
                                   ("480325", "gottpoff-ie-le", 22), ("4c0325", "gottpoff-ie-le", 22), ("488b05", "gotpcrelx-mov-lea", 42)):
            code = bytes.fromhex(source) + bytes(4)
            new = bytearray(code)
            for i, b in engine.rewrite(code, {"offset": 3, "relaxation": name}).items():
                new[i] = b
            self.assertIsNotNone(byte_progress.relaxation_bytes(code, bytes(new), 3, kind, name), source)
            new[1] ^= 1
            self.assertIsNone(byte_progress.relaxation_bytes(code, bytes(new), 3, kind, name), source)
        with self.assertRaises(ValueError):
            engine.rewrite(b"\x48\x8d\x05" + bytes(4), {"offset": 3, "relaxation": "gotpcrelx-mov-lea"})

    def test_operand_must_carry_the_type(self):
        call, _ = engine.decode(b"\xe8" + bytes(4), 0x1000)
        load, _ = engine.decode(b"\x48\x8b\x05" + bytes(4), 0x1000)
        self.assertEqual((call[1][0], load[3][0]), ("branch", "rip"))
        self.assertTrue(engine.allowed({"kind": 4}, "branch", "call"))
        self.assertFalse(engine.allowed({"kind": 9}, "branch", "call"))
        self.assertFalse(engine.allowed({"kind": 4}, "rip", "mov"))
        self.assertFalse(engine.allowed({"kind": 9}, "rip", "lea"))
        with self.assertRaises(ValueError):
            engine.decode(b"\xe8\0\0", 0x1000)

    def test_table_bound_belongs_to_the_index(self):
        lea, load = "48 8d 0d 00 00 00 00", "48 63 04 81"
        bound = lambda text, at: engine.table_bound(engine.decode(bytes.fromhex(text), 0)[1], at)
        self.assertEqual(bound("83 f8 05 77 00" + lea + load, 8), (True, 6))
        self.assertEqual(bound("83 fa 05 77 00" + lea + load, 8), (True, None))
        self.assertEqual(bound("83 f8 05 77 00 eb 00" + lea + load, 10), (True, None))
        self.assertEqual(bound(lea + "90", 3), (False, None))

    def test_symbols(self):
        same = "_RNvNtCsabc_4core9panicking5panic", "_RNvNtCsxyz_4core9panicking5panic"
        self.assertEqual(*map(engine.symbol_key, same))
        self.assertNotEqual(*map(engine.symbol_key, ("_RNvCsabc_4user3run", "_RNvCsxyz_4user3run")))
        self.assertTrue(engine.one_per_program(engine.symbol_key(same[0])))
        self.assertFalse(engine.one_per_program("_RINvNtCs_4core3ptr13drop_in_placeNtCsabc_4user1TE"))
        self.assertIsNone(engine.symbol_key("jump table +0"))


class TransportRelocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = json.loads((PACKET / "comparison.json").read_text())
        cls.previous = json.loads((PACKET / "previous.json").read_text())["windows"]

    def test_manifests(self):
        for packet in (PACKET, ENGINE):
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-transport-relocations-final/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'contradicted.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'witnesses.json'])
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-relocation-engine/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'engine.py', 'offline.log'])
            lines = [line.split("  ") for line in (packet / "MANIFEST.sha256").read_text().splitlines()]
            for digest, name in lines:
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputed_result_and_controls(self):
        with contextlib.redirect_stdout(io.StringIO()):
            engine.write(PACKET, True)
            done = engine.self_test(PACKET)
        self.assertEqual(done["flipped code byte refused"], len(self.previous))
        self.assertGreater(done["moved destination refused (predicted)"], 50)

    def test_counts_and_open_fields(self):
        s = self.result["summary"]
        self.assertEqual(s["placed"], s["predicted_independently"] + s["read_from_115"])
        self.assertEqual(s["fields"], s["placed"] + sum(s["left_open"].values()))
        refuted = {(r["start"], off) for r in self.result["records"] for off, why in r["open"] if why.startswith("refuted: ")}
        # The reused closures format a String path, these four a &str. None of their fields is filled.
        self.assertEqual(refuted, {(start, 19) for start in (0x1505980, 0x17409d0, 0x4773ef0, 0x50df4c0)})
        # One caller Location of the rate-bucket constructor differs from every build.
        self.assertEqual([off for r in self.result["records"] if r["start"] == 0x4784130 for off, _ in r["open"]], [528])
        starts = {start for start, _ in refuted}
        for r in self.result["records"]:
            self.assertEqual(r["raw_equal"], not r["open"])
            self.assertEqual(bool(r["open"]), r["start"] in starts | {0x4784130})
            self.assertEqual(bool(r["fields"]), r["start"] not in starts)

    def test_index_pins_match_the_shards(self):
        pins = json.loads((ROOT / engine.INDEX).read_text())["evidence_sha256"]
        for path in {r["shard"] for r in self.previous} & set(pins):
            self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), pins[path], path)

    def test_registry_rows_reach_these_bodies(self):
        registry = byte_progress.load_registry(ROOT)
        chain = ReplacedRows(ROOT, registry)
        rows = {w["id"]: w for w in registry["windows"]}
        old = {r["id"]: r for r in self.previous}
        for r in self.result["records"]:
            if not r["fields"]:
                self.assertFalse(rows[r["id"]]["source"]["path"].startswith(REL + "/"))
                continue
            row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == REL + "/placed.bin")
            self.assertEqual((row["start"], row["end"], row["source"]["body_sha256"]), (r["start"], r["end"], r["source_body_sha256"]))
            self.assertEqual(chain.compare(row)["raw_equal"], r["raw_equal"])
            self.assertEqual(bool(row.get("relocations")), bool(r["relocations"]))
            self.assertEqual(row["prior_candidate"]["source"], old[r["id"]]["source"])


if __name__ == "__main__":
    unittest.main()
