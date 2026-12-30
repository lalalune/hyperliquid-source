"""Tests for RE-001-i11362-upper-va-owners-w2 (issue #11362 Slice 2)."""
import collections
import csv
import hashlib
import importlib.util
import io
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i11362-upper-va-owners-w2"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_tsv(name):
    return list(csv.DictReader(io.StringIO((PACKET / name).read_text()), delimiter="\t"))


def load_resolver():
    spec = importlib.util.spec_from_file_location("i11362_resolve_upper_w2", PACKET / "resolve_upper.py")
    mod = importlib.util.module_from_spec(spec)
    before = {n: sys.modules.pop(n) for n in ("decode", "features", "labels", "owners") if n in sys.modules}
    path = list(sys.path)
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.path[:] = path
        for n in ("decode", "features", "labels", "owners"):
            sys.modules.pop(n, None)
        sys.modules.update(before)
    return mod


class UpperVaOwnersW2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary = json.loads((PACKET / "summary.json").read_text())
        cls.reg_rows = load_tsv("upper-registered-unknowns.tsv")
        cls.dc_rows = load_tsv("upper-double-claims.tsv")
        cls.unreg_rows = load_tsv("upper-unregistered-unknowns.tsv")
        cls.valid_components = {
            "component:" + c["id"]
            for c in json.loads((ROOT / "research/components.json").read_text())["components"]
        }

    def test_manifest_sha256(self):
        listed = {}
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            listed[name] = digest
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i11362-upper-va-owners-w2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'resolve_upper.py', 'summary.json', 'upper-double-claims.tsv', 'upper-registered-unknowns.tsv', 'upper-unregistered-unknowns.tsv'])
        actual = {p.name for p in PACKET.iterdir() if p.is_file() and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(listed), actual)
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_summary_and_zero_double_counting(self):
        self.assertEqual(self.summary["target_sha256"], TARGET_SHA)
        self.assertEqual(self.summary["upper_floor_va"], "0x4000000")

        # 1. Registered unknowns: 100% resolved (0 unknown)
        self.assertEqual(len(self.reg_rows), self.summary["upper_registered_unknowns"]["total"])
        self.assertEqual(len(self.reg_rows), 135)
        self.assertEqual(sum(int(r["size"]) for r in self.reg_rows), self.summary["upper_registered_unknowns"]["bytes"])
        self.assertEqual(
            dict(sorted(collections.Counter(r["resolved_class"] for r in self.reg_rows).items())),
            self.summary["upper_registered_unknowns"]["by_class"],
        )
        self.assertEqual(sum(1 for r in self.reg_rows if r["resolved_class"] == "unknown"), 0)

        # 2. Double claims: 100% reconciled to a single unique owner
        self.assertEqual(len(self.dc_rows), self.summary["upper_open_double_claims"]["total"])
        self.assertEqual(len(self.dc_rows), 43)
        self.assertEqual(self.summary["upper_open_double_claims"]["unique_owner_assigned"], 43)
        self.assertEqual(sum(1 for r in self.dc_rows if r["resolved_owner"]), 43)

        # 3. Unregistered unknowns: every row has either an owner or a written reason
        self.assertEqual(len(self.unreg_rows), self.summary["upper_unregistered_unknowns"]["total"])
        self.assertEqual(len(self.unreg_rows), 106)
        self.assertEqual(
            self.summary["upper_unregistered_unknowns"]["resolved_with_owner"]
            + self.summary["upper_unregistered_unknowns"]["statically_indeterminate_with_reason"],
            106,
        )

        # Uniqueness & upper-VA boundary across all 3 tables
        for name, rows in (
            ("upper-registered-unknowns.tsv", self.reg_rows),
            ("upper-double-claims.tsv", self.dc_rows),
            ("upper-unregistered-unknowns.tsv", self.unreg_rows),
        ):
            seen = set()
            for r in rows:
                va = int(r["start_va"], 16)
                end = int(r["end_va"], 16)
                self.assertGreaterEqual(va, 0x4000000, name)
                self.assertEqual(end - va, int(r["size"]), f"{name}:{r['start_va']}")
                self.assertNotIn(va, seen, f"duplicate VA in {name}: {va:#x}")
                seen.add(va)
                self.assertTrue(r["evidence"].strip(), f"empty evidence in {name}: {va:#x}")
                own = r["resolved_owner"]
                if r["resolved_class"] == "unknown":
                    self.assertEqual(own, "", f"{name}:{va:#x}")
                else:
                    self.assertTrue(own.startswith(("component:", "crate:", "sysroot:", "native:")), own)
                    if own.startswith("component:"):
                        self.assertIn(own, self.valid_components)

    def test_negative_controls(self):
        mod = load_resolver()
        mod.self_test()

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "target binary is not present")
    def test_target_binary_got_slots_and_literals(self):
        data = TARGET.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), TARGET_SHA)
        shoff, = struct.unpack_from("<Q", data, 40)
        shsz, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        raw = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shsz) for i in range(shnum)]
        table = raw[shstrndx][4]
        sections = {}
        for h in raw:
            p = table + h[0]
            sections[data[p:data.index(0, p)].decode()] = (h[3], h[4], h[5])

        # Verify key R_X86_64_RELATIVE GOT addends cited in our evidence
        _, rela_off, rela_len = sections[".rela.dyn"]
        rel = {}
        for p in range(rela_off, rela_off + rela_len, 24):
            place, info, addend = struct.unpack_from("<QQq", data, p)
            if info & 0xFFFFFFFF == 8:
                rel[place] = addend

        expected_got = {
            0x64E8D08: 0x4224B30,  # staking 0x4224b30
            0x64E7DB8: 0x448D7B0,  # exchange outcome-deploy helper
            0x64E7458: 0x5A6CBC0,  # node-runtime slow abci_state driver
            0x64E7470: 0x595C600,  # node-runtime 0x595c600
            0x64E74F0: 0x4DFF980,  # consensus 0x4dff980
        }
        for slot, target_va in expected_got.items():
            self.assertEqual(rel.get(slot), target_va, f"GOT slot {slot:#x}")

        # Verify cited .rodata literals exist in the binary
        _, ro_off, ro_len = sections[".rodata"]
        rodata = data[ro_off:ro_off + ro_len]
        for lit in (b"ip_rate_limiter_alert_config", b"node slow abci_state driver", b"template already registered"):
            self.assertIn(lit, rodata)


if __name__ == "__main__":
    unittest.main()
