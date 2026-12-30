"""Independent verification and corruption controls for RE-002-i3929-wave20-sysroot-peer-relocations."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-wave20-sysroot-peer-relocations"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SYSROOT_DEPS = frozenset({"rust-core", "rust-alloc", "rust-std", "compiler-builtins"})
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402
from verify_packets import parse_manifest  # noqa: E402


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


class Wave20SysrootPeerRelocations115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.report = json.loads((PACKET / "comparison.json").read_text())
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.rejected = (PACKET / "rejected.bin").read_bytes()
        cls.secs = {s["name"]: s for s in sections(cls.node)}
        cls.shift = cls.secs[".text"]["offset"] - cls.secs[".text"]["address"]
        cls.frames = {f["start"]: f["end"] for f in fde_extents(cls.node)[1] if f["section"] == ".text"}
        # Owners as when the packet was built: later recorded moves (moved-windows.tsv) and the
        # RE-002-node115-library-owner-corrections retags are replayed by the packet itself.
        mod = runpy.run_path(str(PACKET / "rebuild.py"))
        cls.registry = {
            w["start"]: w
            for w in mod["restore_library_owners"](mod["restore"](load_registry(ROOT)["windows"]))
            if w["target"] == "node115"
        }

    def test_manifest_and_digests(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-wave20-sysroot-peer-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin', 'review-replay.log'])
        self.assertEqual(digest(self.node), TARGET_SHA256)
        self.assertEqual(self.report["target_sha256"], TARGET_SHA256)
        self.assertEqual(digest(self.placed), self.report["placed_sha256"])
        self.assertEqual(digest(self.rejected), self.report["rejected_sha256"])
        entries = parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 6)
        for expected, rel in entries:
            self.assertEqual(digest((PACKET / rel).read_bytes()), expected, rel)

    def test_independent_reconstruction_and_negative_controls(self):
        source_by_start = {}
        for rel, expected_sha in self.report["sources"].items():
            raw = (ROOT / rel).read_bytes()
            self.assertEqual(digest(raw), expected_sha, rel)
            if rel.endswith(".json") and not rel.endswith("comparison.json"):
                doc = json.loads(raw)
                blob = (ROOT / rel).parent.joinpath("bodies.bin").read_bytes()
                rows = doc.get("records") if "records" in doc else doc.get("windows", [])
                for row in rows:
                    a, b = row["start"], row["end"]
                    off = row.get("source_offset", row.get("source_body_offset", 0))
                    rels = row.get("relocations")
                    if a not in source_by_start and isinstance(rels, list):
                        source_by_start[a] = (rels, blob[off:off + (b - a)])

        witness_starts = {w[0] for w in self.report["witnesses"]}
        records = self.report["records"]
        unchanged = self.report["unchanged"]
        self.assertEqual(len(records), 199)
        self.assertEqual(len(unchanged), 6)
        self.assertEqual(len(records) + len(unchanged), self.report["stats"]["attempted"])

        full_count = 0
        full_bytes = 0
        placed_fields = 0
        remaining_fields = 0
        gain_total = 0
        by_kind = Counter()
        for r in records:
            a, b = r["start"], r["end"]
            self.assertNotIn(a, witness_starts)
            self.assertIn(r["peer"], witness_starts)
            self.assertEqual(self.frames[a], b)
            self.assertEqual(r["sha256"], r["source_body_sha256"])
            self.assertIn(self.registry[a]["dependency"], SYSROOT_DEPS)
            self.assertIn(self.registry[a]["component"], ("foundation", "evm"))

            orig_rels_raw, unlinked = source_by_start[a]
            self.assertEqual(digest(unlinked), r["unlinked_sha256"])
            piece = self.placed[r["source_offset"]:r["source_offset"] + (b - a)]
            self.assertEqual(digest(piece), r["source_body_sha256"])
            target = self.node[a + self.shift:b + self.shift]
            self.assertEqual(digest(target), r["target_body_sha256"])

            orig_rels = [
                dict(offset=f["offset"], width=4, kind=f.get("kind", f.get("type")), addend=f["addend"])
                for f in orig_rels_raw
            ]
            self.assertEqual(len(orig_rels), len(r["destinations"]))
            rem_offsets = {f["offset"] for f in r["relocations"]}
            rebuilt = bytearray(unlinked)
            placed_offsets = []
            for f, dest in zip(orig_rels, r["destinations"], strict=True):
                pos = f["offset"]
                self.assertEqual(unlinked[pos:pos + 4], bytes(4))
                if pos in rem_offsets:
                    self.assertEqual(piece[pos:pos + 4], bytes(4))
                    remaining_fields += 1
                    continue
                struct.pack_into("<i", rebuilt, pos, dest + f["addend"] - (a + pos))
                self.assertEqual(rebuilt[pos:pos + 4], target[pos:pos + 4])
                shifted = struct.pack("<i", dest + 8 + f["addend"] - (a + pos))
                self.assertNotEqual(shifted, target[pos:pos + 4])
                placed_fields += 1
                by_kind[f["kind"]] += 1
                placed_offsets.append(pos)

            self.assertGreater(len(placed_offsets), 0)
            self.assertEqual(bytes(rebuilt), piece)

            reversed_body = bytearray(piece)
            for pos in placed_offsets:
                reversed_body[pos:pos + 4] = bytes(4)
            self.assertEqual(digest(bytes(reversed_body)), r["unlinked_sha256"])

            res = compare(piece, target, r["relocations"])
            self.assertTrue(res["relocation_qualified"])
            self.assertEqual(res["raw_equal"], not r["relocations"])
            self.assertEqual(res["raw_equal_bytes"], r["raw_equal_bytes"])
            corrupted = bytearray(piece)
            corrupted[placed_offsets[0]] ^= 1
            self.assertFalse(compare(bytes(corrupted), target, r["relocations"])["relocation_qualified"])

            if not r["relocations"]:
                full_count += 1
                full_bytes += b - a
                self.assertEqual(piece, target)
            gain_total += r["raw_equal_bytes"] - r["before_raw_equal_bytes"]

        self.assertEqual(full_count, 39)
        self.assertEqual(full_bytes, 7695)
        self.assertEqual(placed_fields, 875)
        self.assertEqual(remaining_fields, 415)
        self.assertEqual(remaining_fields + sum(len(u["relocations"]) for u in unchanged), 423)
        self.assertEqual(gain_total, 3317)
        self.assertEqual(by_kind[2], 261)
        self.assertEqual(by_kind[4], 79)
        self.assertEqual(by_kind[9], 535)

    def test_deterministic_rebuild_replay(self):
        mod = runpy.run_path(str(PACKET / "rebuild.py"))
        # Recheck the complete linked bodies, then give the historical
        # trial its original peer inputs and witness partition.
        registry = load_registry(ROOT)
        # Rows whose fields a later packet filled go back to the row that packet replaced, over the same window.
        for i, w in enumerate(registry["windows"]):
            w = registry["windows"][i] = unfilled(w, DEPENDENCY_WAVES)
            if w.get("evidence", "").endswith(("-relocations-final/comparison.json", "/RE-001-node115-five-json-field-keys/comparison.json")):
                prior = registry["windows"][i] = w["prior_candidate"]
                for key in ("id", "target", "start", "end", "target_body_sha256"):
                    self.assertEqual(prior[key], w[key])
        peers = {
            "research/work-items/RE-002-node115-deps-wave-serde/comparison.json",
            "research/work-items/RE-002-i3929-wave20-serde-peer-relocations/comparison.json",
        }
        archives = {}
        restored = 0
        own = (PACKET / "comparison.json").relative_to(ROOT).as_posix()
        for w in registry["windows"]:
            prior = w.get("prior_candidate", {})
            if prior.get("evidence") == own:
                # A later packet equals every byte and kept the row this packet placed.
                self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
                self.assertIsNone(w.get("relocations"))
                w.pop("prior_candidate")
                w.update(prior)
                prior = w.get("prior_candidate", {})
            if prior.get("evidence") not in peers and not (
                    w.get("source_kind") == "Rust 1.95.0 Wave 20 sysroot generics"
                    and prior.get("source", {}).get("path") ==
                    "research/work-items/RE-002-node115-wave20-sysroot-mono-census/bodies.bin"):
                continue
            a, b = w["start"], w["end"]
            src = w["source"]
            path, off = src["path"], src["offset"]
            if path not in archives:
                archives[path] = (ROOT / path).read_bytes()
                self.assertEqual(digest(archives[path]), registry["evidence_sha256"][path])
            body = archives[path][off:off + b - a]
            self.assertEqual(body, self.node[a + self.shift:b + self.shift])
            self.assertEqual(digest(body), src["body_sha256"])
            self.assertEqual(src["body_sha256"], w["target_body_sha256"])
            self.assertIsNone(w.get("relocations"))
            w.pop("prior_candidate")
            w.update(prior)
            restored += 1
        self.assertGreaterEqual(restored, 1168)
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            snapshot = Path(tmp) / "registry.json"
            snapshot.write_text(json.dumps(registry, separators=(",", ":")))
            del registry
            outputs, delta = mod["rebuild"](snapshot)
        self.assertEqual(len(delta["windows"]), 199)
        self.assertEqual(outputs["placed.bin"], self.placed)
        self.assertEqual(outputs["rejected.bin"], self.rejected)
        rebuilt_report = json.loads(outputs["comparison.json"])
        for key in (
            "target_sha256",
            "sources",
            "algorithm_sha256",
            "placed_sha256",
            "rejected_sha256",
            "witness_pool_count",
            "witness_pool_sha256",
            "translations_count",
            "translations_sha256",
            "region_cuts",
            "stats",
            "counts",
            "totals",
            "local_calls",
            "witnesses",
            "unchanged",
        ):
            self.assertEqual(rebuilt_report[key], self.report[key], key)
        self.assertEqual(len(rebuilt_report["records"]), len(self.report["records"]))
        for got, exp in zip(rebuilt_report["records"], self.report["records"], strict=True):
            for field in (
                "start",
                "end",
                "peer",
                "source_offset",
                "source_body_sha256",
                "target_body_sha256",
                "unlinked_sha256",
                "before_raw_equal_bytes",
                "raw_equal_bytes",
                "destinations",
                "relocations",
            ):
                self.assertEqual(got[field], exp[field], f"{exp['start']:#x}:{field}")


if __name__ == "__main__":
    unittest.main()
