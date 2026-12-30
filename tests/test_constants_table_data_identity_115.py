"""RE-015 (issue 3909): node 115 constants tables 0x4671d0 (f64) and 0x63f8788 (AwsName VARIANTS) against the harness build."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-constants-table-data-identity"
_SPEC = importlib.util.spec_from_file_location("re015_table_data_identity", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)


class TableDataIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.node = verify.Image(verify.NODE)

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-constants-table-data-identity/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'offline.log', 'ours-f64.bin', 'ours-names-raw.bin', 'records.json', 'verify.py'])
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_f64_table(self) -> None:
        node = self.node.read(verify.F64_NODE, verify.F64_LEN)
        ours = (PACKET / "ours-f64.bin").read_bytes()
        self.assertEqual(node, ours)
        f = self.rec["f64_table"]
        self.assertEqual((f["bytes"], f["raw_equal_bytes"], f["ones"], f["fives"]), (632, 632, 18, 61))

    def test_names_table(self) -> None:
        raw, rows = verify.name_table(self.node, verify.NAMES_NODE, verify.NAMES_N)
        ours = (PACKET / "ours-names-raw.bin").read_bytes()
        self.assertEqual(len(ours), 1264)
        for i in range(79):
            self.assertEqual(raw[16 * i + 8:16 * i + 16], ours[16 * i + 8:16 * i + 16], i)
            self.assertEqual(raw[16 * i:16 * i + 8], bytes(8), i)
            self.assertIsNotNone(rows[i]["relative"], i)
        n = self.rec["names_table"]
        self.assertEqual(n["node_texts_sha256"], hashlib.sha256("\n".join(r["text"] for r in rows).encode()).hexdigest())
        self.assertEqual(len(n["ours"]), 2)
        for row in n["ours"]:
            self.assertEqual((row["both_relative"], row["len_equal"], row["text_equal"], row["non_relocation_bytes_equal"], row["differences"]),
                             (79, 79, 79, 632, []))

    @unittest.skipUnless(verify.OURS.is_file(), "harness not built")
    def test_rebuild_reproduces_records(self) -> None:
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            verify.main()
        self.assertIn("632 B, raw-equal 632, equal True", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
