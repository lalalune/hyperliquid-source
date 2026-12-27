import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3918-evm-gas-to-hype-wei-115"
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


class TestEvmI3918GasToHypeWei115(unittest.TestCase):
    def test_manifest_sha256(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'comparison.json', 'evm_gas_fee.rs', 'placed.bin', 'unlinked.bin', 'verify.py'])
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
        self.assertEqual(sm["windows"], 1)
        self.assertEqual(sm["total_bytes"], 171)
        self.assertEqual(sm["relocation_qualified_windows"], 1)
        self.assertEqual(sm["raw_equal_bytes_after"], 168)
        self.assertEqual(sm["non_relocation_diffs_total"], 0)
        self.assertEqual(sm["relocations_placed"], 1)
        self.assertEqual(sm["relocations_remaining"], 1)
        self.assertEqual(sm["shift8_controls_failed"], 1)
        self.assertEqual(sm["bitflip_controls_failed"], 1)
        self.assertEqual(sm["reversibility_verified"], 1)

    def test_placed_body_matches_node115_modulo_one_open_relocation(self):
        doc = json.loads((PACKET / "comparison.json").read_text())
        placed = (PACKET / "placed.bin").read_bytes()
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        ttext = [s for s in sections(target) if s["name"] == ".text"][0]

        rec = doc["records"][0]
        s, sz = rec["start"], rec["size"]
        tbody = target[
            ttext["offset"] + s - ttext["address"] : ttext["offset"] + s - ttext["address"] + sz
        ]
        res = compare(placed, tbody, rec["relocations"])
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["raw_equal_bytes"], 168)
        self.assertEqual(len(res["non_relocation_difference_offsets"]), 0)


if __name__ == "__main__":
    unittest.main()
