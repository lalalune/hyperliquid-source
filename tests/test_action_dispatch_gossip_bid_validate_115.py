"""RE-010 #3924. Gossip priority bid validator (3 x 343 B): a real link equals node 115 outside two call fields."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-gossip-bid-validate"
SPEC = importlib.util.spec_from_file_location("gossip_bid_validate_115", HERE / "verify.py")
try:
    v = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(v)
except ImportError:
    v = None


def rustc_ready():
    if shutil.which("rustc") is None or shutil.which("readelf") is None:
        return False
    out = subprocess.run(["rustc", "+1.95.0", "--print", "target-libdir", "--target", "x86_64-unknown-linux-gnu"],
                         capture_output=True, text=True, check=False)
    return out.returncode == 0 and Path(out.stdout.strip()).is_dir()


@unittest.skipUnless(v is not None and v.NODE.exists(), "pyelftools or node #115 unavailable")
class GossipBidValidate(unittest.TestCase):
    @unittest.skipUnless(rustc_ready(), "rustc 1.95.0 for x86_64-unknown-linux-gnu unavailable")
    def test_rebuild_reproduces(self):
        v.main([])

    @unittest.skipUnless(rustc_ready(), "rustc 1.95.0 for x86_64-unknown-linux-gnu unavailable")
    def test_negative_controls(self):
        v.main(["--negative"])

    def test_committed_bodies(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(len(record["copies"]), 3)
        from elftools.elf.elffile import ELFFile
        with open(v.NODE, "rb") as handle:
            node = ELFFile(handle)
            for c in record["copies"]:
                body = bytes.fromhex((HERE / c["rebuilt"]).read_text(encoding='utf-8'))
                self.assertEqual(hashlib.sha256(body).hexdigest(), c["rebuilt_sha256"])
                native = v.read_va(node, c["start"], v.SIZE)
                self.assertEqual(hashlib.sha256(native).hexdigest(), c["target_sha256"])
                raw, outside = v.compare(body, native)
                self.assertEqual(outside, [])
                self.assertEqual(raw, c["raw_equal_bytes"])
                self.assertEqual([f["offset"] for f in c["relocations"]], v.CALLS)


if __name__ == "__main__":
    unittest.main()
