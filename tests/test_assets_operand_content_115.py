"""RE-001 #3908: what do the data, call and GOT operands of the assets functions refer to in our objects and in node #115?"""
import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-assets-operand-content"


class AssetsOperandContent(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-assets-operand-content/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'builds/cap.py', 'builds/cross/cargo', 'builds/cross/env.sh', 'builds/cross/fakear', 'builds/cross/fakecc', 'builds/cross/fakeld', 'builds/cross/linux.toml', 'builds/cross/nm', 'builds/cross/rustc', 'builds/cross/sed', 'builds/data-step.sh', 'builds/hb.sh', 'builds/jfix.sh', 'builds/links.py', 'builds/load.py', 'builds/lt.sh', 'builds/pack.py', 'builds/place.py', 'builds/py/sitecustomize.py', 'builds/pycall.py', 'builds/readers.sh', 'builds/stdfix.py', 'builds/step.sh', 'builds/steps.tsv', 'compiled.json.gz', 'content.py', 'counts.json', 'keys.tsv.gz', 'names.tsv.gz', 'names/build.sh', 'names/growth.rs', 'offline.log', 'operands.tsv.gz'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputes_and_controls_are_refused(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "content.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout[-500:] + done.stderr)
        self.assertIn("operands.tsv.gz and counts.json recompute", done.stdout)
        controls = json.loads((PACKET / "counts.json").read_text())["controls"]
        for name in ("address moved by one", "byte of a callee", "byte of a text or constant", "line of a Location", "text behind a pointer"):
            self.assertGreater(controls[name]["tried"], 100, name)
            self.assertEqual(controls[name]["still equal"], 0, name)

    def test_a_changed_record_loses_its_class(self):
        sys.path.insert(0, str(PACKET))
        import content

        data = content.load()
        name, window = next((a, w) for a, w in data["windows"].items() if w["builds"] and any(x[2][0] == "bytes" for x in data["fns"][w["builds"][0][2]][3]))
        image = content.Image()
        classes = lambda d: {off: r[2][0][0] for off, r in content.judge(d, image)[1][int(name, 16)].items()}
        small = {"fns": data["fns"], "windows": {name: dict(window, builds=window["builds"][:1])}}
        before = classes(small)
        bad = copy.deepcopy(small)
        field = next(x for x in bad["fns"][window["builds"][0][2]][3] if x[2][0] == "bytes")
        field[2][1] = "%02x" % (int(field[2][1][:2], 16) ^ 1) + field[2][1][2:]
        after = classes(bad)
        self.assertIn(before[field[0]], content.OK)
        self.assertNotIn(after[field[0]], content.OK)
        self.assertEqual({k for k in before if before[k] != after[k]}, {field[0]})


if __name__ == "__main__":
    unittest.main()
