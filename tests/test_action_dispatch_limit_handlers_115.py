"""RE-010 #3924. Arm 34/42 limit handlers: unplaced rebuilds equal the target outside one declared call relocation."""
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-limit-handlers"
SPEC = importlib.util.spec_from_file_location("limit_handlers_115", HERE / "verify.py")
try:
    verify = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(verify)
except ImportError:
    verify = None


def rustc_ready():
    if shutil.which("rustc") is None:
        return False
    try:
        out = subprocess.run(["rustc", "+1.95.0", "--print", "target-libdir", "--target", "x86_64-unknown-linux-gnu"],
                             capture_output=True, text=True, check=False)
    except OSError:
        return False
    return out.returncode == 0 and Path(out.stdout.strip()).is_dir()


@unittest.skipUnless(verify is not None and verify.d.NODE.exists(), "capstone or node #115 unavailable")
class LimitHandlers(unittest.TestCase):
    @unittest.skipUnless(rustc_ready(), "rustc 1.95.0 for x86_64-unknown-linux-gnu unavailable")
    def test_records_reproduce(self):
        verify.main([])

    def test_unplaced_bodies_differ_only_in_declared_fields(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(sorted(record["groups"]), ["token_delegate", "vault_distribute"])
        self.assertEqual(record["main_rs_sha256"], verify.d.digest((HERE / "main.rs").read_bytes()))
        image = verify.d.read_target(verify.d.NODE.read_bytes())
        for fn, g in verify.GROUPS.items():
            body = bytes.fromhex((HERE / ("rebuilt-%s.hex" % fn)).read_text(encoding='utf-8'))
            self.assertEqual(verify.d.digest(body), record["groups"][fn]["rebuilt"]["sha256"])
            for c, row in zip(g["copies"], record["groups"][fn]["copies"]):
                native = verify.target(c["start"], g["size"], image)
                masked = set()
                for f in row["relocations"]:
                    self.assertEqual((f["width"], f["addend"], f["destination"]), (4, -4, hex(c["callee"])))
                    self.assertEqual(body[f["offset"] - 1], 0xE8)
                    masked |= set(range(f["offset"], f["offset"] + 4))
                diff = {i for i in range(g["size"]) if body[i] != native[i]}
                self.assertTrue(diff <= masked and len(masked) == 4)
                self.assertEqual(g["size"] - len(diff), row["raw_equal_unplaced"])

    def test_wrong_callee_fails(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        g = verify.GROUPS["vault_distribute"]
        rel = record["groups"]["vault_distribute"]["rebuilt"]["relocations"]
        first, second = g["copies"][0], g["copies"][1]
        body = bytes.fromhex((HERE / "rebuilt-vault_distribute.hex").read_text(encoding='utf-8'))
        native = verify.target(first["start"], g["size"])
        self.assertEqual(verify.place(body, rel, first["start"], first["callee"], g["callee_fn"]), native)
        self.assertNotEqual(verify.place(body, rel, first["start"], second["callee"], g["callee_fn"]), native)


if __name__ == "__main__":
    unittest.main()
