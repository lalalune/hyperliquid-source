"""Pin the #115 local Hip3 clone and reject redirected or substituted evidence."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replaced_rows import ReplacedRows  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-hip3-local-clone"


class LocalHip3Clone(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = runpy.run_path(str(PACKET / "check.py"))
        cls.target = cls.check["peer"].target()
        cls.evidence = json.loads((PACKET / "records.json").read_text())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-hip3-local-clone/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'check.py', 'local.patch', 'offline.log', 'records.json', 'source_controls.sh'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_whole_function_and_placement(self):
        self.check["verify"](self.target, self.evidence, self.blob, controls=True)
        local, parent, sibling, alternate = self.evidence["records"][:4]
        self.assertEqual([r["source_length"] for r in (local, parent, sibling, alternate)],
                         [6304, 4942, 6219, 4898])
        self.assertEqual(local["symbol"], sibling["symbol"])
        self.assertNotEqual(local["source_body_sha256"], sibling["source_body_sha256"])
        self.assertEqual(local["comparison"]["raw_equal_bytes"], 5864)
        self.assertEqual(local["comparison"]["equal_non_relocation_bytes"], 5836)
        self.assertEqual(len(local["relocations"]), 117)
        self.assertEqual(len(bytes.fromhex(local["unwind"]["cfa"])), 68)
        self.assertEqual(len(bytes.fromhex(local["unwind"]["lsda"])), 225)
        self.assertEqual(local["unwind"]["personality"], "rust_eh_personality")
        self.assertEqual(local["switches"][1]["entries"][:3], [0x5202AD4] * 3)
        self.assertEqual({r["start"] for r in self.evidence["records"] if "comparison" not in r},
                         {0x5842570, 0x58310C0, 0x5831460})

    def test_one_replacement_retains_original_whole_window(self):
        row, = self.check["candidate"](self.evidence)["windows"]
        self.assertEqual((row["id"], row["component"], row["start"], row["end"]),
                         ("node115-p08-hip3-deploy-clone-5201f30", "action-wire", 0x5201F30, 0x52037D0))
        shard = ROOT / "research/byte-windows/rust-core-p08-hip3-deploy-clone.json"
        live, = json.loads(shard.read_bytes())["windows"]
        self.assertIn(row, list(ReplacedRows(ROOT, {"evidence_sha256": {}}).chain(live)))
        self.assertEqual(row["prior_candidate"], self.check["historical"]())
        self.assertEqual(row["prior_candidate"]["source"]["length"], 6296)
        self.assertEqual(row["prior_candidate"]["comparison_mode"], "extent-mismatch")
        self.assertEqual(row["source"]["body_sha256"], sha256(self.blob[:6304]).hexdigest())
        self.assertEqual(row["relocations"]["pointer"], ["records", 0, "relocations"])

    def test_reject_corruption(self):
        for path, value in [
            (("records", 0, "end"), 0x52037CF),
            (("records", 0, "source_length"), 6296),
            (("records", 0, "unwind", "cfa"), ""),
            (("records", 0, "unwind", "lsda"), ""),
            (("records", 0, "unwind", "sites", 1, 2), 6241),
            (("records", 0, "relocations", 0, "addend"), 0),
            (("records", 0, "relocations", 1, "binding"), 0),
            (("records", 0, "switches", 0, "entries", 17), 0x5202AD4),
            (("records", 1, "switches", 0, "entries", 68), 0x5B3FC65),
            (("literals", "0x64a3eb8", "column"), 47),
            (("prior_candidate", "source", "length"), 6304),
        ]:
            with self.subTest(path=path):
                copy = deepcopy(self.evidence)
                node = copy
                for item in path[:-1]:
                    node = node[item]
                node[path[-1]] = value
                with self.assertRaises(ValueError):
                    self.check["verify"](self.target, copy, self.blob)
        with self.assertRaisesRegex(ValueError, "source digest"):
            self.check["verify"](self.target, self.evidence, self.blob[:-1])


if __name__ == "__main__":
    unittest.main()
