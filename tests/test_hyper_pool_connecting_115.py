"""Verification and negative controls for RE-002-node115-hyper-pool-connecting (node #115, #11389).
hyper 0.14.16 (base of z_forks/hyper-fork) Pool::connecting, rebuilt in a lane where LLVM promotes its &self argument.
"""
import hashlib
import importlib.util
import json
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

import sys  # noqa: E402

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _PacketTests:
    __test__ = False
    REL = None
    PREFIX = None
    EXPECT = None  # {start: (bytes, symbol fragment)}
    HARNESS_SOURCES = {}
    LOCATION_KEYS = ()

    @classmethod
    def setUpClass(cls):
        cls.packet = ROOT / cls.REL
        spec = importlib.util.spec_from_file_location("census_" + cls.PREFIX.replace("-", "_"), cls.packet / "census.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.doc = json.loads((cls.packet / "census.json").read_text())
        cls.bodies = (cls.packet / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_and_manifest(self):
        self.assertEqual(_sha(self.target), TARGET_SHA256)
        self.assertEqual(self.doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(self.mod.WINDOW_PREFIX, self.PREFIX)
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-hyper-pool-connecting/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/f16-body-cgu2/Cargo.lock', 'harness/f16-body-cgu2/Cargo.toml', 'harness/f16-body-cgu2/bin_h/Cargo.toml', 'harness/f16-body-cgu2/bin_h/src/main.rs', 'harness/f16-body-cgu2/lib_h/Cargo.toml', 'harness/f16-body-cgu2/lib_h/src/lib.rs', 'licenses.json', 'offline.log', 'reproduce.py', 'sweep.log'])
        entries = verify_packets.parse_manifest(self.packet / "MANIFEST.sha256")
        rels = {rel for _, rel in entries}
        for need in ("census.py", "census.json", "bodies.bin", "offline.log", "README.md"):
            self.assertIn(need, rels)
        for digest, rel in entries:
            p = self.packet / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(_sha(p.read_bytes()), digest, rel)

    def test_expected_windows(self):
        starts = {r["start"]: r for r in self.doc["records"]}
        self.assertEqual(set(starts), set(self.EXPECT))
        for s, (size, frag) in self.EXPECT.items():
            self.assertEqual(starts[s]["bytes"], size)
            self.assertIn(frag, starts[s]["source_symbol"])
            self.assertTrue(starts[s]["id"].startswith(self.PREFIX))
            self.assertEqual(starts[s]["dependency"], "vendored-crates")
            for loc in starts[s]["locations"]:
                self.assertTrue(any(k in loc for k in self.LOCATION_KEYS), loc)

    def test_harness_safety_and_pins(self):
        for d, srcs in self.HARNESS_SOURCES.items():
            for rel in srcs:
                src = (self.packet / d / rel).read_text()
                self.assertIn("forbid(unsafe_code)", src)
                self.assertNotIn("unsafe ", src)
            text = "".join(p.read_text() for p in (self.packet / d).rglob("Cargo.toml"))
            self.assertIn('tracing = { version = "=0.1.41", features = ["log"] }', text)
            self.assertIn('log = { version = "=0.4.35", features = ["max_level_off"] }', text)
            self.assertIn('h2 = "=0.3.26"', text)
            lock = (self.packet / d / "Cargo.lock").read_text()
            for name, ver in (("tokio", "1.53.1"), ("futures-util", "0.3.31"), ("tracing-core", "0.1.34"), ("bytes", "1.11.1")):
                self.assertIn('name = "%s"\nversion = "%s"' % (name, ver), lock, (d, name))
            joined = "".join((self.packet / d / rel).read_text() for rel in srcs)
            self.assertIn("Box<dyn std::error::Error + Send + Sync>", joined)

    def test_negative_controls(self):
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr13drop_in_place17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN11hl_h2_probe3foo17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN10serde_json2de4from17h0000000000000000E"))
        t_va, t_off = self.text["address"], self.text["offset"]
        for r in self.doc["records"]:
            s, e = r["start"], r["end"]
            body = self.bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
            tgt = self.target[t_off + (s - t_va):t_off + (e - t_va)]
            self.assertTrue(byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"])
            masked = set()
            for rel in r["relocations"]:
                masked.update(range(max(0, rel["offset"] - 4), min(len(body), rel["offset"] + 12)))
            flip_i = next(i for i in range(len(body)) if i not in masked)
            bad = bytearray(body)
            bad[flip_i] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"], r["id"])
            self.assertEqual(self.fde_by_start.get(s), e)

    def test_staged_byte_progress_load_coverage(self):
        delta = self.mod.build_delta(self.doc["records"], _sha(self.bodies), _sha((self.packet / "census.json").read_bytes()))
        self.assertEqual(len(delta["windows"]), self.doc["window_count"])
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        bw["windows"] = [w for w in bw["windows"] if not w["id"].startswith(self.PREFIX)]
        bw["windows"].extend(delta["windows"])
        bw["evidence_sha256"].update(delta["evidence_sha256"])
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=ROOT / "work", suffix=".json", mode="w", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            json.dump(bw, tmp)
        try:
            cov = byte_progress.load_coverage(ROOT, tmp_path.relative_to(ROOT).as_posix(), components)
        finally:
            tmp_path.unlink(missing_ok=True)
        rows = [r for r in cov["windows"] if r["id"].startswith(self.PREFIX)]
        self.assertEqual(len(rows), self.doc["window_count"])
        self.assertEqual(sum(r["bytes"] for r in rows), self.doc["total_bytes"])
        self.assertTrue(all(r["relocation_qualified"] for r in rows))


class HyperPoolConnecting115Tests(_PacketTests, unittest.TestCase):
    __test__ = True
    REL = "research/work-items/RE-002-node115-hyper-pool-connecting"
    PREFIX = "node115-hpc-"
    EXPECT = {0x2b0a820: (1601, "10connecting17")}
    HARNESS_SOURCES = {"harness/f16-body-cgu2": ("lib_h/src/lib.rs", "bin_h/src/main.rs")}
    LOCATION_KEYS = ("z_forks/hyper-fork/src/client/pool.rs", "library/alloc/src/sync.rs")

    def test_callers_pass_promoted_pointer(self):
        t_va, t_off = self.text["address"], self.text["offset"]

        def at(va, n):
            return self.target[t_off + (va - t_va):t_off + (va - t_va) + n]

        for call in (0x2afc571, 0x2b675f5):
            b = at(call, 5)
            self.assertEqual(b[0], 0xE8)
            self.assertEqual(call + 5 + struct.unpack("<i", b[1:])[0], 0x2b0a820)
        self.assertEqual(at(0x2afc552, 7), bytes.fromhex("4c8bbbc0000000"))
        self.assertEqual(at(0x2afc569, 3), bytes.fromhex("4c89fe"))
        lane = (self.packet / "harness/f16-body-cgu2/Cargo.toml").read_text()
        self.assertIn("[profile.release.package.hl_i3929_hhw2_bin16]\ncodegen-units = 2", lane)


if __name__ == "__main__":
    unittest.main()
