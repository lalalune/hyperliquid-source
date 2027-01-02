"""RE-010 #3924. Venue name handler (three router copies, three monomorphs): rebuild equals each copy outside fourteen declared relocations; literals and jump table checked by content."""
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-venue-name-handlers"
SPEC = importlib.util.spec_from_file_location("venue_name_115", HERE / "verify.py")
try:
    v = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(v)
except ImportError:
    v = None


def rustc_ready():
    if shutil.which("rustc") is None:
        return False
    out = subprocess.run(["rustc", "+1.95.0", "--print", "target-libdir", "--target", "x86_64-unknown-linux-gnu"],
                         capture_output=True, text=True, check=False)
    return out.returncode == 0 and Path(out.stdout.strip()).is_dir()


@unittest.skipUnless(v is not None and v.d.NODE.exists(), "capstone or node #115 unavailable")
class VenueName(unittest.TestCase):
    @unittest.skipUnless(rustc_ready(), "rustc 1.95.0 for x86_64-unknown-linux-gnu unavailable")
    def test_rebuild_reproduces(self):
        v.main([])

    @unittest.skipUnless(rustc_ready(), "rustc 1.95.0 for x86_64-unknown-linux-gnu unavailable")
    def test_negative_control(self):
        v.main(["--negative"])

    def test_committed_body(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        bodies = dict()
        for key, meta in record["rebuilt"].items():
            bodies[key] = bytes.fromhex((HERE / meta["source"]).read_text(encoding='utf-8'))
            self.assertEqual(v.d.digest(bodies[key]), meta["sha256"])
        image = v.d.read_target(v.d.NODE.read_bytes())
        self.assertEqual(len(record["copies"]), 3)
        for c in record["copies"]:
            body = bodies[c["layout"]]
            native = v.target(image, c["start"])
            self.assertEqual(v.d.digest(native), c["target_sha256"])
            rel = [dict(offset=f["offset"], kind=f["kind"], symbol=f["symbol"], addend=f["addend"]) for f in c["relocations"]]
            arms = [int(a, 16) for f in c["relocations"] if "arms" in f for a in f["arms"]]
            lits = {f["offset"]: bytes(f["addend"] + 4) + f["literal"].encode() for f in c["relocations"] if "literal" in f}
            fields, masked, diff = v.compare(body, rel, native, image, c["start"], None, arms, lits)
            self.assertEqual(fields, c["relocations"])
            self.assertTrue(set(diff) <= masked)
            self.assertEqual(v.SIZE - len(diff), c["raw_equal_bytes"])


if __name__ == "__main__":
    unittest.main()
