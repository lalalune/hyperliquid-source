import hashlib
import json
import shutil
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-quorum-engine-115"
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare
from elf_index import sections
from verify_packets import parse_manifest, resolved


def has_rustc_195() -> bool:
    rustup_bin = Path("/usr/local/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc")
    if rustup_bin.exists():
        return True
    rustc = shutil.which("rustc")
    if not rustc:
        return False
    p = subprocess.run([rustc, "--version"], capture_output=True, text=True)
    if p.returncode == 0 and "1.95.0" in p.stdout:
        return True
    p2 = subprocess.run([rustc, "+1.95.0", "--version"], capture_output=True, text=True)
    return p2.returncode == 0 and "1.95.0" in p2.stdout


class TestBridgeI3917QuorumEngine115(unittest.TestCase):
    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3917-bridge-quorum-engine-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bridge_quorum.rs', 'comparison.json', 'placed.bin', 'unlinked.bin', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        rows = parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 6)
        for expected_digest, rel in rows:
            target = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(target, f"Unresolved manifest row: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_digest, f"Digest mismatch for {rel}")

    def test_verify_check_and_optional_double_build_under_dash_O(self):
        flag = "--double-build" if has_rustc_195() else "--check"
        proc = subprocess.run(
            [sys.executable, "-B", "-O", str(PACKET / "verify.py"), flag],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "CHECK_PASS")
        sm = out["summary"]
        self.assertEqual(sm["windows"], 4)
        self.assertEqual(sm["total_bytes"], 1789)
        self.assertEqual(sm["raw_equal_windows_after"], 4)
        self.assertEqual(sm["raw_equal_bytes_after"], 1789)
        self.assertEqual(sm["non_relocation_diffs_total"], 0)
        self.assertEqual(sm["relocations_placed"], 16)
        self.assertEqual(sm["relocations_remaining"], 0)
        self.assertEqual(sm["shift8_controls_failed"], 16)
        self.assertEqual(sm["bitflip_controls_failed"], 4)
        self.assertEqual(sm["reversibility_verified"], 4)

    def test_placed_bodies_match_node115_and_reverse_to_unlinked_compiler_bytes(self):
        doc = json.loads((PACKET / "comparison.json").read_text())
        unlinked_all = (PACKET / "unlinked.bin").read_bytes()
        placed_all = (PACKET / "placed.bin").read_bytes()
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        ttext = [s for s in sections(target) if s["name"] == ".text"][0]

        self.assertEqual(len(doc["records"]), 4)
        for rec in doc["records"]:
            s, sz = rec["start"], rec["size"]
            tbody = target[
                ttext["offset"] + s - ttext["address"] : ttext["offset"] + s - ttext["address"] + sz
            ]
            ubody = unlinked_all[rec["unlinked_offset"] : rec["unlinked_offset"] + sz]
            pbody = placed_all[rec["placed_offset"] : rec["placed_offset"] + sz]
            self.assertEqual(pbody, tbody, rec["id"])
            self.assertTrue(compare(pbody, tbody, [])["raw_equal"], rec["id"])

            patched = bytearray(ubody)
            for f in rec["fields"]:
                off = f["offset"]
                disp = f["destination"] + f["addend"] - (s + off)
                struct.pack_into("<i", patched, off, disp)
            self.assertEqual(bytes(patched), pbody, rec["id"])


if __name__ == "__main__":
    unittest.main()
