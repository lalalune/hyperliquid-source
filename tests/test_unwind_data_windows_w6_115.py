"""Unit tests for RE-002 #11364 Wave 6 unified unwind data-window closure."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-data-windows-w6"
SHARD = ROOT / "research/data-windows/unwind-data-windows-w6.json"
INDEX = ROOT / "research/data-windows.json"
NODE = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PINNED_FILES = ("fde.bin", "hdr.bin", "lsda.bin", "records.tsv", "sources.txt")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestUnwindDataWindowsW6(unittest.TestCase):
    def test_manifest_sha256_complete(self):
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), "MANIFEST.sha256 missing")
        entries = {}
        for line in manifest.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            digest, rel = line.split(None, 1)
            entries[rel] = digest
        actual_files = sorted(
            p.relative_to(PACKET).as_posix()
            for p in PACKET.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        )
        self.assertEqual(sorted(entries.keys()), actual_files, "MANIFEST.sha256 must cover 100% of non-manifest files")
        for rel, want in entries.items():
            self.assertEqual(sha256(PACKET / rel), want, f"MANIFEST mismatch for {rel}")

    def test_shard_schema_summary_and_pins(self):
        summary = json.loads((PACKET / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["target_sha256"], TARGET_SHA)

        shard_doc = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual(shard_doc["schema_version"], 1)
        self.assertEqual(shard_doc["windows"], [])
        wins = shard_doc["data_windows"]
        self.assertEqual(len(wins), summary["total_windows"])

        # Verify section totals, source slices, and internal disjointness
        by_sec = {}
        blob_cache = {}
        for w in wins:
            self.assertEqual(w["target"], "node115")
            self.assertIsNone(w["relocations"])
            src = w["source"]
            self.assertEqual(src["encoding"], "binary")
            self.assertEqual(src["length"], w["size"])
            self.assertEqual(src["body_sha256"], w["target_body_sha256"])
            sp = src["path"]
            if sp not in blob_cache:
                blob_cache[sp] = (ROOT / sp).read_bytes()
            chunk = blob_cache[sp][src["offset"]:src["offset"] + src["length"]]
            self.assertEqual(len(chunk), w["size"])
            self.assertEqual(hashlib.sha256(chunk).hexdigest(), w["target_body_sha256"])
            by_sec.setdefault(w["section"], []).append((w["address"], w["address"] + w["size"]))

        total_bytes = 0
        for sec, ivs in by_sec.items():
            ivs.sort()
            for i in range(1, len(ivs)):
                self.assertLessEqual(ivs[i - 1][1], ivs[i][0], f"internal overlap in {sec}")
            sec_bytes = sum(b - a for a, b in ivs)
            self.assertEqual(sec_bytes, summary["sections"][sec]["added_bytes"])
            self.assertEqual(len(ivs), summary["sections"][sec]["windows"])
            total_bytes += sec_bytes
        self.assertEqual(total_bytes, summary["total_added_bytes"])

        # Verify index listing and evidence pins
        idx = json.loads(INDEX.read_text(encoding="utf-8"))
        self.assertIn("research/data-windows/unwind-data-windows-w6.json", idx["shards"])
        for name in PINNED_FILES:
            rel = f"research/work-items/{PACKET.name}/{name}"
            self.assertEqual(idx["evidence_sha256"].get(rel), sha256(PACKET / name), f"pin mismatch: {rel}")

    def test_zero_overlap_with_all_other_data_shards(self):
        own_wins = json.loads(SHARD.read_text(encoding="utf-8"))["data_windows"]
        own_by_sec = {}
        for w in own_wins:
            own_by_sec.setdefault(w["section"], []).append((w["address"], w["address"] + w["size"]))
        for ivs in own_by_sec.values():
            ivs.sort()

        idx = json.loads(INDEX.read_text(encoding="utf-8"))
        for s in idx["shards"]:
            sname = s if isinstance(s, str) else s["path"]
            if sname == "research/data-windows/unwind-data-windows-w6.json":
                continue
            p = ROOT / sname
            raw = p.read_bytes() if p.is_file() else subprocess.run(
                ["git", "-C", str(ROOT), "show", f"HEAD:{sname}"], capture_output=True, check=True
            ).stdout
            if b".eh_frame" not in raw and b".gcc_except_table" not in raw:
                continue
            doc = json.loads(raw)
            for w in doc.get("data_windows") or []:
                if w.get("target") != "node115":
                    continue
                ivs = own_by_sec.get(w.get("section"))
                if not ivs:
                    continue
                a, b = w["address"], w["address"] + w["size"]
                # Binary search overlap check
                lo, hi = 0, len(ivs)
                while lo < hi:
                    mid = (lo + hi) // 2
                    if ivs[mid][1] <= a:
                        lo = mid + 1
                    else:
                        hi = mid
                if lo < len(ivs):
                    self.assertLessEqual(b, ivs[lo][0], f"overlap with {sname} in {w['section']} at {a:#x}")

    def test_committed_evidence_text_zero_faults(self):
        spec = importlib.util.spec_from_file_location("tcet", ROOT / "tests/test_committed_evidence_text.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        readme = PACKET / "README.md"
        _, err = mod.examine(readme)
        self.assertIsNone(err, f"test_committed_evidence_text fault: {err}")

    @unittest.skipUnless(NODE.is_file() and NODE.stat().st_size > 1_000_000, "node #115 binary absent")
    def test_byte_progress_compare_data_and_register_checks(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress as bp  # noqa: E402
        from elftools.elf.elffile import ELFFile  # noqa: E402

        wins = json.loads(SHARD.read_text(encoding="utf-8"))["data_windows"]
        dyn_relocs = bp.load_dynamic_relocations(NODE) if hasattr(bp, "load_dynamic_relocations") else {}
        with open(NODE, "rb") as f:
            elf = ELFFile(f)
            sec_data = {
                name: (elf.get_section_by_name(name)["sh_addr"], elf.get_section_by_name(name).data())
                for name in (".eh_frame", ".eh_frame_hdr", ".gcc_except_table")
            }
        blob_cache = {}
        for w in wins:
            src = w["source"]
            sp = src["path"]
            if sp not in blob_cache:
                blob_cache[sp] = (ROOT / sp).read_bytes()
            src_bytes = blob_cache[sp][src["offset"]:src["offset"] + src["length"]]
            base, sdata = sec_data[w["section"]]
            off = w["address"] - base
            tgt_bytes = sdata[off:off + w["size"]]
            res = bp.compare_data(src_bytes, tgt_bytes, w.get("relocations") or [], dyn_relocs, w["address"])
            self.assertTrue(res["raw_equal"], f"compare_data not raw_equal: {w['id']}")
            self.assertEqual(res["equal_non_relocation_bytes"], w["size"], f"size mismatch: {w['id']}")

        for flag in ("--check", "--self-test"):
            proc = subprocess.run(
                [sys.executable, "-O", "-B", str(PACKET / "register.py"), flag],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, f"register.py {flag} failed:\n{proc.stdout}\n{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
