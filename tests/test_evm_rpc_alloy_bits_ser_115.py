"""Offline verification and negative controls for RE-011-i3922-alloy-bits-ser-298d2f0 (node #115, Part of #3922)."""
import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_REL = "research/work-items/RE-011-i3922-alloy-bits-ser-298d2f0"
PACKET = ROOT / PACKET_REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import vaults_registry_i3925  # noqa: E402
import verify_packets  # noqa: E402


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EvmRpcAlloyBitsSer115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.reg = vaults_registry_i3925.load()

    def test_manifest_and_licenses(self):
        self.assertEqual(_sha(self.node), TARGET_SHA256)
        self.assertEqual(self.doc["target_sha256"], TARGET_SHA256)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-alloy-bits-ser-298d2f0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'const-hex-LICENSE-APACHE', 'const-hex-LICENSE-MIT', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'register.py', 'verify.py'])
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        names = {rel for _, rel in entries}
        for req in (
            "README.md",
            "build.sh",
            "verify.py",
            "register.py",
            "records.json",
            "bodies.bin",
            "offline.log",
            "const-hex-LICENSE-MIT",
            "const-hex-LICENSE-APACHE",
            "harness/Cargo.toml",
            "harness/Cargo.lock",
            "harness/src/main.rs",
        ):
            self.assertIn(req, names, req)
        for digest_hex, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(_sha(p.read_bytes()), digest_hex, rel)
        self.assertEqual(
            _sha((PACKET / "const-hex-LICENSE-MIT").read_bytes()),
            "23f18e03dc49df91622fe2a76176497404e46ced8a715d9d2b67a7446571cca3",
        )
        self.assertEqual(
            _sha((PACKET / "const-hex-LICENSE-APACHE").read_bytes()),
            "62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a",
        )

    def test_verify_self_test_and_controls(self):
        out = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("PASS 2 FDEs, 3429 B, 14/14 controls rejected", out.stdout)
        self.assertEqual(out.stdout.count("rejected "), 14)

    def test_register_verify_and_prior_preserved(self):
        out = subprocess.run(
            [sys.executable, "-B", str(PACKET / "register.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("Verified 2 superseded windows: ['0x298d2f0', '0x298e150']", out.stdout)
        self.assertEqual(vaults_registry_i3925.overlaps(), [])

        by_id = {w["id"]: w for w in self.reg["windows"] if w.get("target") == "node115"}
        expect = {
            "node115-i3929-hse2-298d2f0": (0x298D2F0, 1719, 1571, 1563, 1567, [579, 581, 583, 585]),
            "node115-i3929-hse2-298e150": (0x298E150, 1710, 1562, 1554, 1558, [594, 596, 598, 600]),
        }
        secs = byte_progress.sections(self.node)
        text = next(s for s in secs if s["name"] == ".text")
        t_va, t_off = text["address"], text["offset"]

        for wid, (va, size, raw_eq, fixed_eq, prior_raw, prior_diffs) in expect.items():
            w = by_id[wid]
            self.assertEqual((w["start"], w["end"]), (va, va + size))
            self.assertEqual(w["component"], "foundation")
            self.assertEqual(w["dependency"], "vendored-crates")
            self.assertEqual(w["evidence"], f"{PACKET_REL}/records.json")
            self.assertIn("prior_candidate", w)
            prior = w["prior_candidate"]
            self.assertEqual(prior["id"], wid)
            self.assertTrue(prior["evidence"].endswith("RE-002-i3929-harness-same-extent-wave2/census.json"))

            target = self.node[t_off + (va - t_va) : t_off + (va - t_va) + size]
            self.assertEqual(_sha(target), w["target_body_sha256"])

            # Verify current window via byte_progress.compare
            src = w["source"]
            body = self.bodies[src["offset"] : src["offset"] + src["length"]]
            self.assertEqual(_sha(body), src["body_sha256"])
            rel_ptr = w["relocations"]["pointer"]
            rels = self.doc
            for k in rel_ptr:
                rels = rels[k]
            res = byte_progress.compare(body, target, rels)
            self.assertTrue(res["relocation_qualified"])
            self.assertEqual(res["non_relocation_difference_offsets"], [])
            self.assertEqual(res["raw_equal_bytes"], raw_eq)
            self.assertEqual(res["equal_non_relocation_bytes"], fixed_eq)

            # Verify preserved prior_candidate replays to exact 4-byte store-order diff
            prior_blob = (ROOT / prior["source"]["path"]).read_bytes()
            prior_body = prior_blob[prior["source"]["offset"] : prior["source"]["offset"] + prior["source"]["length"]]
            self.assertEqual(_sha(prior_body), prior["source"]["body_sha256"])
            prior_doc = json.loads((ROOT / prior["relocations"]["path"]).read_text(encoding="utf-8"))
            prior_rels = prior_doc
            for k in prior["relocations"]["pointer"]:
                prior_rels = prior_rels[k]
            prior_res = byte_progress.compare(prior_body, target, prior_rels)
            self.assertFalse(prior_res["relocation_qualified"])
            self.assertEqual(prior_res["raw_equal_bytes"], prior_raw)
            self.assertEqual(prior_res["non_relocation_difference_offsets"], prior_diffs)

    def test_harness_safety_and_pins(self):
        src = (PACKET / "harness/src/main.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", src)
        self.assertNotIn("unsafe ", src)
        toml = (PACKET / "harness/Cargo.toml").read_text(encoding="utf-8")
        for pin in (
            'alloy-primitives = { version = "=1.6.1"',
            'serde = { version = "=1.0.229"',
            'serde_json = { version = "=1.0.152"',
            'tikv-jemallocator = "=0.6.0"',
            'const-hex = { path = "const-hex-1.14.0" }',
        ):
            self.assertIn(pin, toml)
        lock = (PACKET / "harness/Cargo.lock").read_text(encoding="utf-8")
        for name, ver in (
            ("alloy-primitives", "1.6.1"),
            ("const-hex", "1.14.0"),
            ("serde", "1.0.229"),
            ("serde_core", "1.0.229"),
            ("serde_json", "1.0.152"),
            ("tikv-jemallocator", "0.6.0"),
        ):
            self.assertIn(f'name = "{name}"\nversion = "{ver}"', lock)

    def test_callers_in_node115(self):
        secs = byte_progress.sections(self.node)
        text = next(s for s in secs if s["name"] == ".text")
        t_va, t_off = text["address"], text["offset"]
        for rec in self.doc["records"]:
            for caller in rec["callers"]:
                site = caller["site"]
                raw = self.node[t_off + (site - t_va) : t_off + (site - t_va) + 5]
                self.assertEqual(raw, bytes.fromhex(caller["insn"]))
                self.assertEqual(raw[0], 0xE8)
                rel, = struct.unpack_from("<i", raw, 1)
                self.assertEqual(site + 5 + rel, rec["start"])


if __name__ == "__main__":
    unittest.main()
