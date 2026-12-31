"""Verification and negative controls for RE-002-i3929-ruint-serde-census (node #115, Refs #3929)."""
import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-002-i3929-ruint-serde-census"
PACKET = ROOT / REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_ruser_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RuintSerdeCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-ruint-serde-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'licenses.json', 'offline.log'])
        self.assertEqual(_sha(self.target), TARGET_SHA256)
        self.assertEqual(self.doc["target_sha256"], TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 9)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(_sha(p.read_bytes()), digest, rel)

    def test_harness_safety_licenses_and_attribution(self):
        for rel in ("harness/src/main.rs",):
            src = (PACKET / rel).read_text()
            self.assertIn("#![forbid(unsafe_code)]", src)
            self.assertNotIn("unsafe ", src)
        licenses = json.loads((PACKET / "licenses.json").read_text())
        self.assertGreaterEqual(len(licenses), 5)
        for pkg, lic in licenses.items():
            if lic.startswith("NOT-FETCHED"):
                continue
            self.assertNotEqual(lic, "UNKNOWN", pkg)
            self.assertTrue(
                any(
                    k in lic
                    for k in ("MIT", "Apache", "BSD", "Zlib", "Unlicense", "ISC", "0BSD", "CC0", "Unicode", "BSL", "MPL")
                ),
                pkg,
            )
        for name, ver in (
            ("ruint", "1.21.1"), ("alloy-primitives", "1.6.1"), ("serde_json", "1.0.154"), ("rmp-serde", "1.3.0"),
            ("tikv-jemallocator", "0.6.0"),
        ):
            self.assertIn(f"{name} {ver}", licenses)
        self.assertEqual(self.doc["window_count"], 43)
        self.assertEqual(self.doc["window_count"], len(self.doc["records"]))
        self.assertEqual(self.doc["total_bytes"], 7659)
        self.assertEqual(self.doc["raw_equal_bytes"], 6560)
        self.assertEqual(self.doc["rejected_first_party_location"], 0)
        seen = set()
        for r in self.doc["records"]:
            self.assertEqual(r["dependency"], "vendored-crates")
            self.assertEqual(r["component"], "foundation")
            self.assertTrue(r["id"].startswith("node115-i3929-ruser-"))
            self.assertNotIn("drop_in_place", r["source_symbol"])
            self.assertNotIn("hl_ru_probe", r["source_symbol"])
            self.assertIsNotNone(self.mod.classify_symbol(r["source_symbol"]))
            self.assertNotIn(r["id"], seen)
            seen.add(r["id"])

    def test_negative_controls_rejected(self):
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr13drop_in_place17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN11hl_ru_probe4main17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN5tokio7runtime4park17h0000000000000000E"))
        self.assertIsNotNone(self.mod.classify_symbol("_ZN5ruint3fmt11StackString9write_str17h0000000000000000E"))
        self.assertTrue(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"))
        self.assertTrue(self.mod.is_first_party_location("l1/src/exchange.rs:42"))
        self.assertFalse(
            self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/z_vendor/ruint/src/support/serde.rs:48")
        )

        t_va, t_off = self.text["address"], self.text["offset"]
        for r in self.doc["records"]:
            s, e = r["start"], r["end"]
            body = self.bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
            tgt = self.target[t_off + (s - t_va):t_off + (e - t_va)]
            self.assertTrue(byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"])
            masked = set()
            for rel in r["relocations"]:
                off = rel["offset"]
                masked.update(range(max(0, off - 4), min(len(body), off + 12)))
            flip_i = next(i for i in range(len(body)) if i not in masked)
            bad = bytearray(body)
            bad[flip_i] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"], r["id"])
            self.assertNotEqual(self.fde_by_start.get(s + 1), e + 1)
            self.assertEqual(self.fde_by_start.get(s), e)

        loc_rec = next((x for x in self.doc["records"] if x["locations"]), None)
        if loc_rec is not None:
            s = loc_rec["start"]
            poisoned = dict(self.loc_by_va)
            for rel in loc_rec["relocations"]:
                if rel.get("kind", rel.get("type")) == 2:
                    disp = struct.unpack_from("<i", self.target, t_off + (s - t_va) + rel["offset"])[0]
                    tva = s + rel["offset"] + disp - rel["addend"]
                    if tva in poisoned:
                        poisoned[tva] = "/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"
                        break
            self.assertIsNone(self.mod.check_location_proof(self.target, self.text, poisoned, s, loc_rec["relocations"]))

    def test_windows_and_split(self):
        starts = {r["start"]: r for r in self.doc["records"]}
        for s, size, name in ((0x2A1B0F0, 77, "11visit_bytes"),):
            self.assertEqual(starts[s]["bytes"], size)
            self.assertIn(name, starts[s]["source_symbol"])
        mid = None
        for s in self.mod.sections(self.target):
            if s["name"] == ".text":
                mid = s["address"] + s["size"] // 2
        self.assertEqual(mid, 0x3C04E80)
        lower = [r for r in self.doc["records"] if r["end"] <= mid]
        self.assertEqual((len(lower), sum(r["bytes"] for r in lower)), (15, 2298))
        self.assertEqual(self.doc["location_proven_windows"], 4)
        for r in self.doc["records"]:
            self.assertNotIn("hl_ru_probe", r["source_symbol"])
            for loc in r["locations"]:
                self.assertIn("/z_vendor/", loc)
        toml = (PACKET / "harness/Cargo.toml").read_text()
        self.assertIn('ruint = { version = "=1.21.1"', toml)
        log = (PACKET / "offline.log").read_text()
        self.assertIn("VERIFIED: 43 FDEs, 7,659 B", log)
        self.assertIn("below .text midpoint 0x3c04e80: 15 2298 B", log)
        self.assertIn("src/algorithms/mul.rs:73: (_, lhs) = lhs.split_at_mut(1);", log)

    def test_staged_byte_progress_load_coverage(self):
        delta = self.mod.build_delta(self.doc["records"], _sha(self.bodies), _sha((PACKET / "census.json").read_bytes()))
        self.assertEqual(len(delta["windows"]), self.doc["window_count"])
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        prefix = self.mod.WINDOW_PREFIX
        bw["windows"] = [w for w in bw["windows"] if not w["id"].startswith(prefix)]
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
        rows = [r for r in cov["windows"] if r["id"].startswith(prefix)]
        self.assertEqual(len(rows), self.doc["window_count"])
        self.assertEqual(sum(r["bytes"] for r in rows), self.doc["total_bytes"])
        self.assertEqual(sum(r["raw_equal_bytes"] for r in rows), self.doc["raw_equal_bytes"])
        self.assertTrue(all(r["relocation_qualified"] for r in rows))
        self.assertTrue(all(r.get("dependency") == "vendored-crates" for r in rows))


if __name__ == "__main__":
    unittest.main()
