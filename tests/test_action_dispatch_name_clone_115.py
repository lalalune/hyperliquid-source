"""RE-010 #3924. Router-2 name clone handler 0x532fe80: rebuild equals the target outside four declared relocations."""
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-name-clone-532fe80"
SPEC = importlib.util.spec_from_file_location("name_clone_115", HERE / "verify.py")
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
class NameClone(unittest.TestCase):
    @unittest.skipUnless(rustc_ready(), "rustc 1.95.0 for x86_64-unknown-linux-gnu unavailable")
    def test_rebuild_reproduces(self):
        v.main([])

    @unittest.skipUnless(rustc_ready(), "rustc 1.95.0 for x86_64-unknown-linux-gnu unavailable")
    def test_negative_control(self):
        v.main(["--negative"])

    def test_committed_body(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        body = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        image = v.d.read_target(v.d.NODE.read_bytes())
        native = v.target(image)
        self.assertEqual(v.d.digest(native), record["target_sha256"])
        self.assertEqual(v.d.digest(body), record["rebuilt"]["sha256"])
        rel = [dict(offset=f["offset"], kind=f["kind"], symbol=f["symbol"], addend=f["addend"]) for f in record["relocations"]]
        fields, masked, diff = v.compare(body, rel, native, image)
        self.assertEqual(fields, record["relocations"])
        self.assertTrue(set(diff) <= masked)
        self.assertEqual(v.SIZE - len(diff), record["raw_equal_bytes"])
        bad = bytearray(body)
        bad[0] ^= 1
        self.assertFalse(set(i for i in range(v.SIZE) if bad[i] != native[i]) <= masked)


if __name__ == "__main__":
    unittest.main()
