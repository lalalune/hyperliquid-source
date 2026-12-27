"""Verification and negative controls for RE-009-i3910-storage-residual-rebuilds (node #115, Refs #3910)."""
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-residual-rebuilds"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def load():
    spec = importlib.util.spec_from_file_location("i3910_resid_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class StorageResidualRebuilds115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text, _, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_and_manifest(self):
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-residual-rebuilds/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'check.sh', 'controls.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/btmap/Cargo.toml', 'harness/btmap/src/lib.rs', 'harness/src/main.rs', 'licenses.json', 'offline.log'])
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 9)
        for digest, rel in entries:
            self.assertEqual(_sha((PACKET / rel).read_bytes()), digest, rel)

    def test_records_and_restriction(self):
        self.assertEqual((self.doc["window_count"], self.doc["total_bytes"], self.doc["raw_equal_bytes"]), (7, 781, 655))
        r = next(x for x in self.doc["records"] if x["start"] == 0x1696120)
        self.assertEqual((r["start"], r["end"]), (0x1696120, 0x1696184))
        self.assertIn("anyhow4kind5Adhoc3new", r["source_symbol"])
        self.assertEqual((r["component"], r["dependency"], r["crate_version"]), ("storage", "vendored-crates", "1.0.86"))
        residual = self.mod.residual_starts()
        self.assertEqual(len(residual), 31)
        self.assertEqual(residual[r["start"]], r["end"])
        self.assertIsNone(self.mod.classify_symbol("_ZN14hl_resid_probe5adhoc17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr13drop_in_place17h0000000000000000E"))
        src = (PACKET / "harness/src/main.rs").read_text()
        self.assertIn("#![forbid(unsafe_code)]", src)
        self.assertNotIn("unsafe ", src)
        self.assertEqual(json.loads((PACKET / "licenses.json").read_text())["anyhow 1.0.86"], "MIT OR Apache-2.0")
        log = (PACKET / "offline.log").read_text()
        self.assertIn("VERIFIED: 7 FDEs, 781 B (655 raw-equal)", log)
        self.assertIn("0x5c8afb0 std (rustc-1.95.0-sysroot) _RNvMs2_NtCsjrHSEGnQ3l9_3std9backtraceNtB5_9Backtrace7capture", log)

    def test_btreemap_from_iter(self):
        r = next(x for x in self.doc["records"] if x["start"] == 0x5165970)
        self.assertEqual((r["end"], r["bytes"], r["raw_equal_bytes"], r["tier"]), (0x5165ae2, 370, 326, "standard"))
        self.assertEqual((r["crate"], r["dependency"]), ("alloc", "rust-alloc"))
        self.assertIn("FromIterator", r["source_symbol"])
        t_va, t_off = self.text["address"], self.text["offset"]
        body = self.bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
        tgt = self.target[t_off + (r["start"] - t_va):t_off + (r["end"] - t_va)]
        self.assertEqual(len(body), len(tgt))
        self.assertTrue(byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"])
        dests = set(b["destination"] for b in r["bindings"])
        self.assertTrue(set([0x5b77f30, 0x4ce0120, 0x53ea0e0, 0x51b2290]) <= dests)

    def test_tokio_guard_drop(self):
        r = next(x for x in self.doc["records"] if x["start"] == 0x2ab9190)
        self.assertEqual((r["end"], r["bytes"], r["tier"]), (0x2ab9292, 258, "standard"))
        self.assertEqual((r["crate"], r["crate_version"], r["dependency"]), ("tokio", "1.53.1", "vendored-crates"))
        self.assertTrue(r["source_symbol"].startswith(self.mod.TOKIO_GUARD_PREFIX))
        self.assertIsNotNone(self.mod.classify_symbol(r["source_symbol"]))
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr40drop_in_place$LT$hl_resid_probe..Out$GT$17h0000000000000000E"))
        t_va, t_off = self.text["address"], self.text["offset"]
        body = self.bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
        tgt = self.target[t_off + (r["start"] - t_va):t_off + (r["end"] - t_va)]
        self.assertEqual(len(body), len(tgt))
        self.assertTrue(byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"])
        self.assertIn(bytes.fromhex("c7442408020000004d8b6f10")[:8], tgt)
        self.assertIn(bytes.fromhex("bae8030000"), tgt)
        self.assertEqual(sum(1 for b in r["bindings"] if b["destination"] == 0x2ab3c40), 2)

    def test_negative_byte_flip(self):
        t_va, t_off = self.text["address"], self.text["offset"]
        r = self.doc["records"][0]
        body = self.bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
        tgt = self.target[t_off + (r["start"] - t_va):t_off + (r["end"] - t_va)]
        self.assertTrue(byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"])
        masked = set()
        for rel in r["relocations"]:
            masked.update(range(max(0, rel["offset"] - 4), rel["offset"] + 12))
        i = next(k for k in range(len(body)) if k not in masked)
        bad = bytearray(body)
        bad[i] ^= 1
        self.assertFalse(byte_progress.compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"])

    def test_small_tier_label_gate(self):
        small = dict((r["start"], r) for r in self.doc["records"] if r["tier"] == "label-bound-small")
        self.assertEqual(sorted((s, r["bytes"]) for s, r in small.items()),
                         [(0x1695cd0, 12), (0x1698d10, 23), (0x46dcf90, 9), (0x56161a0, 9)])
        data = (ROOT / self.mod.TARGET).read_bytes()
        got = self.mod.got_targets(data)
        labels = self.mod.registered_labels()
        for s, r in small.items():
            self.assertEqual(r["dependency"], "rust-core")
            self.assertEqual(len(r["bindings"]), len(r["relocations"]))
            for b in r["bindings"]:
                self.assertEqual(b["status"], "label-bound")
                self.assertEqual(self.mod.label_bound(b["symbol"], b["destination"], got, labels), b["label"])
        io_label = small[0x46dcf90]["bindings"][0]["destination"]
        anyhow_sym = small[0x1695cd0]["bindings"][0]["symbol"]
        self.assertIsNone(self.mod.label_bound(anyhow_sym, io_label, got, labels))
        rejected = self.doc["rejected_small_unbound_candidates"]
        self.assertEqual(sorted(x["start"] for x in rejected), [0x46dcf90, 0x56161a0])
        self.assertTrue(all("anyhow" in x["source_symbol"] for x in rejected))

    def test_staged_load_coverage(self):
        delta = self.mod.build_delta(self.doc["records"], _sha(self.bodies), _sha((PACKET / "census.json").read_bytes()))
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        prefix = self.mod.WINDOW_PREFIX
        bw["windows"] = [w for w in bw["windows"] if not w["id"].startswith(prefix)] + delta["windows"]
        bw["evidence_sha256"].update(delta["evidence_sha256"])
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=ROOT / "work", suffix=".json", mode="w", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            json.dump(bw, tmp)
        try:
            cov = byte_progress.load_coverage(ROOT, tmp_path.relative_to(ROOT).as_posix(), components)
        finally:
            tmp_path.unlink(missing_ok=True)
        rows = [r for r in cov["windows"] if r["id"].startswith(prefix)]
        self.assertEqual((len(rows), sum(r["bytes"] for r in rows)), (7, 781))
        self.assertTrue(all(r["relocation_qualified"] and r["component"] == "storage" for r in rows))


if __name__ == "__main__":
    unittest.main()
