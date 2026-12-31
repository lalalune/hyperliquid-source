import hashlib
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-012-node115-agy-runtime-batch5"
SHARD = ROOT / "research/byte-windows/agy-runtime-batch5.json"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAgyRuntimeBatch5Node115(unittest.TestCase):
    def test_manifest_and_offline_lockfile(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-agy-runtime-batch5/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'cases.json', 'harness/deps/Cargo.lock', 'harness/deps/Cargo.toml', 'harness/deps/src/lib.rs', 'harness/ips.rs', 'harness/l1_map.rs', 'harness/lock_read.rs', 'harness/sampler.rs', 'records.json', 'verify.py'])
        manifest = (ITEM / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(manifest), 10)
        for line in manifest:
            digest, rel = line.split("  ", 1)
            actual = hashlib.sha256((ITEM / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, rel)
        lock = (ITEM / "harness/deps/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock)

    def test_replay_and_controls_pure_stdlib(self):
        saved_elftools = sys.modules.get("elftools")
        saved_capstone = sys.modules.get("capstone")
        sys.modules["elftools"] = None
        sys.modules["capstone"] = None
        try:
            v = load_module("agy_runtime_batch5_verify", ITEM / "verify.py")
            rec, fs = v.load()
            self.assertEqual(len(rec["models"]), 3)
            node = v.Node()
            v.replay(node, rec, fs)
            v.controls(node)
        finally:
            if saved_elftools is None:
                sys.modules.pop("elftools", None)
            else:
                sys.modules["elftools"] = saved_elftools
            if saved_capstone is None:
                sys.modules.pop("capstone", None)
            else:
                sys.modules["capstone"] = saved_capstone

    def test_byte_windows_registration_overlaps_and_compare(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        bw_text = (ROOT / "research/byte-windows.json").read_text()
        self.assertEqual(len(bw_text.splitlines()), 1)
        bw = json.loads(bw_text)
        shard_rel = "research/byte-windows/agy-runtime-batch5.json"
        self.assertIn(shard_rel, bw["shards"])
        for rel in (
            shard_rel,
            "research/work-items/RE-012-node115-agy-runtime-batch5/bodies.bin",
            "research/work-items/RE-012-node115-agy-runtime-batch5/records.json",
        ):
            self.assertEqual(
                bw["evidence_sha256"][rel],
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
            )

        shard = json.loads(SHARD.read_text())
        expected_ids = [
            "node115-agy-runtime-batch5-2a50930",
            "node115-agy-runtime-batch5-4d56a00",
            "node115-agy-runtime-batch5-4d566f0",
        ]
        self.assertEqual([w["id"] for w in shard["windows"]], expected_ids)
        for w in shard["windows"]:
            self.assertNotIn("dependency", w)

        reg = byte_progress.load_registry(ROOT)
        our_spans = [(w["start"], w["end"], w["id"]) for w in shard["windows"]]
        for w in reg["windows"]:
            if w["id"] in expected_ids:
                continue
            for s, e, wid in our_spans:
                if w["start"] < e and s < w["end"]:
                    self.fail(f"Overlap between {wid} and {w['id']}")

        by_id = {w["id"]: w for w in reg["windows"]}
        v = load_module("agy_runtime_batch5_verify_cmp", ITEM / "verify.py")
        node = v.Node()
        bodies = (ITEM / "bodies.bin").read_bytes()
        rec = json.loads((ITEM / "records.json").read_text())
        expected_stats = [
            ("node115-agy-runtime-batch5-2a50930", 2855, 55 * 4),
            ("node115-agy-runtime-batch5-4d56a00", 781, 11 * 4),
            ("node115-agy-runtime-batch5-4d566f0", 769, 11 * 4),
        ]
        for idx, (wid, size, rel_bytes) in enumerate(expected_stats):
            w = by_id[wid].get("prior_candidate") or by_id[wid]
            source = bodies[w["source"]["offset"] : w["source"]["offset"] + w["source"]["length"]]
            target = node.read(w["start"], w["end"] - w["start"])
            res = byte_progress.compare(source, target, rec["models"][idx]["fields"])
            self.assertEqual(res["bytes"], size)
            self.assertEqual(res["relocation_bytes"], rel_bytes)
            self.assertEqual(res["equal_non_relocation_bytes"], size - rel_bytes)
            self.assertEqual(res["non_relocation_bytes"], size - rel_bytes)
            self.assertEqual(res["non_relocation_difference_offsets"], [])
            self.assertTrue(res["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
