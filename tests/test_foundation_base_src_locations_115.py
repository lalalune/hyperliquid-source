"""RE-001 issue 3906: base/src panic Location records of node 115 as foundation data windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-base-src-locations"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import locations  # noqa: E402
import byte_progress  # noqa: E402


class BaseSrcLocations115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-base-src-locations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/base/Cargo.toml', 'probe-src/base/src/api_secrets.rs', 'probe-src/base/src/api_url.rs', 'probe-src/base/src/bucket_guard.rs', 'probe-src/base/src/build_mode.rs', 'probe-src/base/src/c_guard.rs', 'probe-src/base/src/chain_ext.rs', 'probe-src/base/src/cid.rs', 'probe-src/base/src/crit_msg.rs', 'probe-src/base/src/curl.rs', 'probe-src/base/src/daily_liner.rs', 'probe-src/base/src/data_cache.rs', 'probe-src/base/src/ema_tracker.rs', 'probe-src/base/src/file_mod_time_tracker.rs', 'probe-src/base/src/fodname.rs', 'probe-src/base/src/fu.rs', 'probe-src/base/src/http_client.rs', 'probe-src/base/src/l1_map.rs', 'probe-src/base/src/l1_map/entry.rs', 'probe-src/base/src/lazy_mutex.rs', 'probe-src/base/src/lib.rs', 'probe-src/base/src/liner.rs', 'probe-src/base/src/lock_id.rs', 'probe-src/base/src/log.rs', 'probe-src/base/src/log/handle.rs', 'probe-src/base/src/log/state.rs', 'probe-src/base/src/lu.rs', 'probe-src/base/src/production.rs', 'probe-src/base/src/quorum_policy.rs', 'probe-src/base/src/ren.rs', 'probe-src/base/src/shell.rs', 'probe-src/base/src/short_string.rs', 'probe-src/base/src/singleton_set.rs', 'probe-src/base/src/slack_alert.rs', 'probe-src/base/src/time.rs', 'probe-src/base/src/u.rs', 'probe-src/base/src/wallet.rs', 'probe.bin', 'records.json', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        locations.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(doc["records"]), 247)
        self.assertEqual(doc["probe_records"], 142)
        self.assertEqual(len({(r["file"], r["line"], r["column"]) for r in doc["records"]}), 142)

    def test_probe_source_places_calls(self):
        doc = json.loads((PACKET / "records.json").read_text())
        for r in doc["records"]:
            text = (PACKET / "probe-src" / r["file"]).read_text().splitlines()[r["line"] - 1]
            self.assertTrue(text[r["column"] - 1:].startswith(locations.CALL), r["address"])

    def test_every_base_src_record(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertTrue(all(r["file"].startswith("base/src/") for r in doc["records"]))
        self.assertEqual(len({r["file"] for r in doc["records"]}), 33)

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-foundation-location-")]
        self.assertEqual(len(mine), 247)
        self.assertEqual(sum(r["bytes"] for r in mine), 5928)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 8 and r["component"] == "foundation"
                            and not r.get("dependency") and r["section"] == ".data.rel.ro" for r in mine))


if __name__ == "__main__":
    unittest.main()
