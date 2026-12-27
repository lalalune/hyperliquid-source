"""RE-001 #3925: what do the data, call and GOT operands of the 272 vaults functions refer to in our objects and in node #115?"""
import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-vaults-operand-content"


def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class VaultsOperandContent(unittest.TestCase):
    def test_manifest(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputes_and_controls_are_refused(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "content.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout[-500:] + done.stderr)
        self.assertIn("operands.tsv.gz and counts.json recompute", done.stdout)
        controls = json.loads((PACKET / "counts.json").read_text())["controls"]
        for name in ("address moved by one", "byte of a callee", "byte of a text or constant", "line of a Location", "text behind a pointer"):
            self.assertGreater(controls[name]["tried"], 100, name)
            self.assertEqual(controls[name]["still equal"], 0, name)

    def test_the_current_list(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "current.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout[-500:] + done.stderr)
        now = json.loads((PACKET / "current.json").read_text())
        self.assertEqual((now["functions"], now["bytes"], now["operands"]), (262, 386587, 7306))
        self.assertEqual((now["equal_by_content"], now["equal_by_name_only"], now["not_shown_equal"]), (4666, 237, 2403))
        self.assertEqual(len(now["functions_without_a_build"]), 32)
        self.assertEqual(now["by_class"]["no build has this body"], 1174)
        self.assertEqual(now["of_these_built_again_by_a_later_packet"], [])
        self.assertEqual(sum(v["tried"] for k, v in now["controls"].items() if k.startswith("records ")), 32)
        self.assertEqual(sum(sum(c.values()) for c in now["joined_since_the_table"].values()), 58)
        self.assertEqual(set(now["joined_since_the_table"]), {"0x51d10d0", "0x50f8a80", "0x561de40"})
        self.assertTrue(all(c["tried"] and not c["still equal"] for c in now["controls"].values()))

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
