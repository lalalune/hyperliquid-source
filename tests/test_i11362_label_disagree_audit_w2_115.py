"""Tests for RE-001-i11362-label-disagree-audit-w2 (issue #11362 Slice 2)."""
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
PACKET = ROOT / "research/work-items/RE-001-i11362-label-disagree-audit-w2"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_auditor():
    spec = importlib.util.spec_from_file_location("i11362_audit_labels_w2", PACKET / "audit_labels.py")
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


class LabelDisagreeAuditW2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary = json.loads((PACKET / "summary.json").read_text())
        cls.rows = list(csv.DictReader(io.StringIO((PACKET / "label-disagree-audit.tsv").read_text()), delimiter="\t"))
        cls.by_va = {r["start_va"]: r for r in cls.rows}

    def test_manifest_sha256(self):
        listed = {}
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            listed[name] = digest
        actual = {p.name for p in PACKET.iterdir() if p.is_file() and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(listed), actual)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i11362-label-disagree-audit-w2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'audit_labels.py', 'label-disagree-audit.tsv', 'offline.log', 'summary.json'])
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_summary_and_counts(self):
        self.assertEqual(self.summary["target_sha256"], TARGET_SHA)
        self.assertEqual(len(self.rows), self.summary["total_windows"])
        self.assertEqual(len(self.rows), 286)
        self.assertEqual(sum(int(r["size"]) for r in self.rows), self.summary["total_bytes"])
        self.assertEqual(
            dict(sorted(collections.Counter(r["verdict"] for r in self.rows).items())),
            self.summary["by_verdict"],
        )
        self.assertEqual(
            dict(sorted(collections.Counter(r["audit_rule"] for r in self.rows).items())),
            self.summary["by_audit_rule"],
        )
        self.assertEqual(len(self.summary["mislabeled_windows"]), 10)
        # Verify none of the 5 remaining Chain windows actually decode Chain
        for va in ("0x3bd70a0", "0x3d43700", "0x3d43ae0", "0x4d69e90", "0x57c2e00"):
            self.assertEqual(self.by_va[va]["audit_rule"], "mislabel-callee-variant-table")
            self.assertNotEqual(self.by_va[va]["recommended_owner"], "component:constants")

    def test_negative_controls(self):
        mod = load_auditor()
        mod.self_test()

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "target binary is not present")
    def test_target_relro_variant_tables_prove_all_10_mislabels(self):
        data = TARGET.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), TARGET_SHA)
        shoff, = struct.unpack_from("<Q", data, 40)
        shsz, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        raw = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shsz) for i in range(shnum)]
        strtab = raw[shstrndx][4]
        sections = {}
        for h in raw:
            p = strtab + h[0]
            sections[data[p:data.index(0, p)].decode()] = (h[3], h[4], h[5])

        _, rela_off, rela_len = sections[".rela.dyn"]
        rel = {}
        for p in range(rela_off, rela_off + rela_len, 24):
            place, info, addend = struct.unpack_from("<QQq", data, p)
            if info & 0xFFFFFFFF == 8:
                rel[place] = addend

        relro_va, relro_off, _ = sections[".data.rel.ro"]
        ro_va, ro_off, _ = sections[".rodata"]

        def read_table(va, count):
            out = []
            for i in range(count):
                slot = va + 16 * i
                ptr = rel[slot]
                ln, = struct.unpack_from("<Q", data, (slot + 8) - relro_va + relro_off)
                out.append(data[ptr - ro_va + ro_off:ptr - ro_va + ro_off + ln].decode())
            return out

        self.assertEqual(read_table(0x642F1A0, 4), ["accelerated", "constitutional", "ecosystem", "electoral"])
        self.assertEqual(read_table(0x6476010, 4), ["accelerated", "constitutional", "ecosystem", "electoral"])
        self.assertEqual(read_table(0x649C1E8, 4), ["accelerated", "constitutional", "ecosystem", "electoral"])
        self.assertEqual(read_table(0x642F0C0, 3), ["yes", "no", "abstain"])
        self.assertEqual(read_table(0x6475FE0, 3), ["yes", "no", "abstain"])
        self.assertEqual(read_table(0x6437378, 4), ["borrow", "supply", "repay", "withdraw"])
        self.assertEqual(read_table(0x6479B90, 4), ["borrow", "supply", "repay", "withdraw"])
        self.assertEqual(read_table(0x64B0958, 4), ["borrow", "supply", "repay", "withdraw"])


if __name__ == "__main__":
    unittest.main()
