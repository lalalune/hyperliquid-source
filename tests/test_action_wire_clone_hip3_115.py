"""Offline Linux #115 tests for the Hip3 Clone, Star drop and Order iterator evidence."""
import hashlib
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-005-i3912-clone-wire"


class Hip3Clone(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-clone-wire/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'check.py', 'clone_tests.rs', 'hip3.patch', 'offline.log', 'order.patch', 'order.sh', 'records.json', 'source_controls.sh'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, filename = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / filename).read_bytes()).hexdigest(), digest)

    def test_replay_and_mutations(self):
        check = runpy.run_path(str(PACKET / "check.py"))
        t = check["target"]()
        evidence = json.loads((PACKET / "records.json").read_text())
        data = (PACKET / "bodies.bin").read_bytes()
        check["verify"](t, evidence, data, controls=True)
        rows = evidence["records"]
        self.assertEqual([len(r["relocations"]) for r in rows[:3]], [116, 7, 10])
        self.assertEqual([r["comparison"]["raw_equal_bytes"] for r in rows[:3]], [5840, 253, 862])
        self.assertEqual(
            [(w["start"], w["component"], w.get("dependency")) for w in check["candidate"](evidence)["windows"]],
            [(0x5B58140, "action-wire", None), (0x5954ED0, "action-wire", None),
             (0x3D98140, "foundation", "rust-alloc")],
        )
        for part in ("end", "source_length", "fde"):
            with self.subTest(field=part):
                rows[0][part] += 1
                with self.assertRaises(ValueError):
                    check["verify"](t, evidence, data, controls=False)
                rows[0][part] -= 1
        entries = rows[0]["switches"][1]["entries"]
        entries[5] = entries[4]
        with self.assertRaisesRegex(ValueError, "switch mismatch"):
            check["verify"](t, evidence, data, controls=False)


if __name__ == "__main__":
    unittest.main()
