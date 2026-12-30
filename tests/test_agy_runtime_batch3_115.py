import hashlib
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-012-node115-agy-runtime-batch3"
SHARD = ROOT / "research/byte-windows/agy-runtime-batch3.json"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAgyRuntimeBatch3Node115(unittest.TestCase):
    def test_manifest_and_offline_lockfile(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-agy-runtime-batch3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'cases.json', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/net_utils/Cargo.toml', 'probe/net_utils/src/channel.rs', 'probe/net_utils/src/lib.rs', 'probe/node/Cargo.toml', 'probe/node/src/channel.rs', 'probe/node/src/lib.rs', 'probe/node/src/node.rs', 'probe/node/src/senders.rs', 'probe/node/src/users.rs', 'records.json', 'verify.py'])
        manifest = (ITEM / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(manifest), 15)
        for line in manifest:
            digest, rel = line.split("  ", 1)
            actual = hashlib.sha256((ITEM / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, rel)
        lock = (ITEM / "probe/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock)

    def test_replay_and_controls_pure_stdlib(self):
        saved_elftools = sys.modules.get("elftools")
        saved_capstone = sys.modules.get("capstone")
        sys.modules["elftools"] = None
        sys.modules["capstone"] = None
        try:
            v = load_module("agy_runtime_batch3_verify", ITEM / "verify.py")
            rec, fs = v.load()
            self.assertEqual(len(rec["models"]), 2)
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

    def test_byte_windows_registration_and_compare(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        bw_text = (ROOT / "research/byte-windows.json").read_text()
        self.assertEqual(len(bw_text.splitlines()), 1)
        bw = json.loads(bw_text)
        self.assertIn("research/byte-windows/agy-runtime-batch3.json", bw["shards"])
        for rel in (
            "research/work-items/RE-012-node115-agy-runtime-batch3/bodies.bin",
            "research/work-items/RE-012-node115-agy-runtime-batch3/records.json",
        ):
            self.assertEqual(
                bw["evidence_sha256"][rel],
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
            )

        shard = json.loads(SHARD.read_text())
        ids = {w["id"] for w in shard["windows"]}
        self.assertEqual(
            ids,
            {
                "node115-agy-runtime-batch3-2e06ac0",
                "node115-agy-runtime-batch3-2e06e40",
            },
        )
        reg = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in reg["windows"]}
        v = load_module("agy_runtime_batch3_verify_cmp", ITEM / "verify.py")
        node = v.Node()
        bodies = (ITEM / "bodies.bin").read_bytes()
        rec = json.loads((ITEM / "records.json").read_text())
        for idx, wid in enumerate(sorted(ids)):
            w = by_id[wid].get("prior_candidate") or by_id[wid]
            start = w["start"]
            end = w["end"]
            src_off = w["source"]["offset"]
            src_len = w["source"]["length"]
            source = bodies[src_off : src_off + src_len]
            target = node.read(start, end - start)
            res = byte_progress.compare(source, target, rec["models"][idx]["fields"])
            self.assertEqual(res["bytes"], 882)
            self.assertEqual(res["relocation_bytes"], 80)
            self.assertEqual(res["equal_non_relocation_bytes"], 802)
            self.assertEqual(res["non_relocation_bytes"], 802)
            self.assertEqual(res["non_relocation_difference_offsets"], [])
            self.assertTrue(res["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
