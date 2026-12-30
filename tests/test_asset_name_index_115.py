"""Offline checks of RE-004-node115-asset-name-index (0x46aa760, #3908)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-asset-name-index"
TARGET = ROOT / "artifacts/node/115/hl-node"


class AssetNameIndexTests(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-asset-name-index/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/jem_shim.rs', 'harness/l1/failure.rs', 'harness/l1/lib.rs', 'harness/l1/names.rs', 'harness/l1/num.rs', 'harness/main.rs', 'offline.log', 'records.json', 'verify.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_registered_once_from_this_packet(self):
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=1, bytes=1048, relocations=15))
        r, = rec["records"]
        self.assertEqual((r["start"], r["end"], r["raw_equal_bytes"]), (0x46AA760, 0x46AAB78, 988))
        rows = [w for w in json.loads((ROOT / "research/byte-windows/assets-p02.json").read_text())["windows"]
                if w["start"] < r["end"] and w["end"] > r["start"]]
        w, = rows
        self.assertEqual((w["id"], w["start"], w["end"]), ("node115-fp-i3908-p02v-46aa760", r["start"], r["end"]))
        self.assertNotIn("comparison_mode", w)
        self.assertEqual((w.get("prior_candidate") or w)["source"]["body_sha256"], r["source_body_sha256"])
        self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])

    def test_log_names_the_rejected_source_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("NEGATIVE source control"), 3)
        self.assertIn("REBUILD OK: two identical builds", log)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_digit_table(self):
        rec = json.loads((PACKET / "records.json").read_text())["records"][0]
        tables = {d["destination"] for d in rec["destinations"] if d.get("unchecked_data")}
        self.assertEqual(tables, {"0x46ea12"})
        # .rodata is mapped at its file offset.
        with TARGET.open("rb") as f:
            f.seek(0x46EA12)
            self.assertEqual(f.read(200), b"".join(b"%02d" % n for n in range(100)))

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test_rejects_corruption(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("SELF-TEST OK: 8 bit controls", out)
        self.assertEqual(out.count("NEGATIVE"), 9)


if __name__ == "__main__":
    unittest.main()
