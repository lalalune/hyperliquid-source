"""Static controls for #115 heartbeat maps and the duplicate policy."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-005-ser-a-heartbeat"
V = runpy.run_path(str(ITEM / "verify.py"))


class Heartbeat115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tgt, cls.image = V["V"]["target"]()
        cls.saved = json.loads((ITEM / "records.json").read_text())

    def test_static_replay_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-ser-a-heartbeat/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/probe.rs', 'harness/rows.rs', 'offline.log', 'records.json', 'verify.py'])
        subprocess.run(["sha256sum", "--check", "--quiet", "MANIFEST.sha256"], cwd=ITEM, check=True)
        V["verify"](self.saved, self.tgt, self.image)

    def test_duplicate_policy_and_frame(self):
        for corruption in ("wrong source", "alternate policy", "frame"):
            with self.subTest(corruption=corruption):
                bad = copy.deepcopy(self.saved)
                row = bad["compiled"]["last"]
                if corruption == "wrong source":
                    # Rotate the independently compiled section, retaining its size.
                    body = bytes.fromhex(row["body"])
                    body = body[1:] + body[:1]
                    row.update(body=body.hex(), sha256=hashlib.sha256(body).hexdigest())
                elif corruption == "alternate policy":
                    bad["compiled"]["last"] = bad["compiled"]["first"]
                else:
                    row["frame"]["cie"] = "00"
                with self.assertRaises(ValueError):
                    V["verify"](bad, self.tgt, self.image)

    def test_wire_references(self):
        for addr in [*V["CALLS"], *V["NAMES"], *V["SLOTS"], 0x451270,
                     0x27028b1, 0x2dd27cd, 0x2db00ce, 0x2dd283e, 0x2cf0676, 0x2cf06fb]:
            with self.subTest(address=hex(addr)):
                def read(va, length):
                    # Point one read at the following byte without altering the ELF.
                    p = self.image.offset(va) + int(va == addr)
                    return self.image.data[p:p + length]
                with self.assertRaises(ValueError):
                    V["edges"](read, self.image.relative)

    def test_sort_slot_is_not_interchangeable(self):
        image = copy.copy(self.image)
        image.relative = dict(image.relative)
        image.relative[0x64e8670] = image.relative[0x64e8658]
        with self.assertRaisesRegex(ValueError, "observations"):
            V["verify"](self.saved, self.tgt, image)


if __name__ == "__main__":
    unittest.main()
