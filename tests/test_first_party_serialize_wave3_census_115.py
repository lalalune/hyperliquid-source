import importlib.util
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-first-party-serialize-wave3-census"
sys.path.insert(0, str(ROOT / "tools"))

# Load this packet's census.py by path, not by bare `import census`:
# five packets each ship a top-level `census` module, so in one pytest
# process the first import won and later files silently tested another
# packet's data (wave2-5 failed together, passed alone).
_spec = importlib.util.spec_from_file_location('fp_serialize_w3_census_115', PACKET / "census.py")
census = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(census)
import verify_packets  # noqa: E402


class FirstPartySerializeWave3Census115Test(unittest.TestCase):
    def test_manifest_and_forbid_unsafe(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-first-party-serialize-wave3-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.py', 'family_meta.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'nv-replay.log', 'records.json'])
        manifest = PACKET / "MANIFEST.sha256"
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 8)
        for expected, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), f"missing manifest entry {rel}")
            self.assertEqual(census.sha(p.read_bytes()), expected, f"digest mismatch for {rel}")
        src = (PACKET / "harness/src/main.rs").read_text()
        self.assertIn("#![forbid(unsafe_code)]", src)
        self.assertNotIn("unsafe ", src)

    def test_verify_and_negative_controls(self) -> None:
        data = census.verify_committed()
        s = data["summary"]
        self.assertEqual(s["total_windows"], 186)
        self.assertEqual(s["total_bytes"], 102977)
        self.assertEqual(s["components_matched"], 20)
        self.assertEqual(census.run_self_tests(data), 4)

    def test_all_records_strict_first_party_and_rodata_anchored(self) -> None:
        data = json.loads((PACKET / "records.json").read_text())
        for r in data["records"]:
            self.assertIn("hl_node115_serialize_wave3_census", r["symbol"])
            self.assertIn("Serialize", r["symbol"])
            self.assertNotIn("drop_in_place", r["symbol"])
            self.assertEqual(r["anchor_mode"], "rodata")
            self.assertGreaterEqual(len(r["authenticated_strings"]), min(r["expected_count"], 2))

    def test_zero_overlap_against_byte_windows(self) -> None:
        data = json.loads((PACKET / "records.json").read_text())
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        existing_ivs = [
            (int(w["start"]), int(w["end"]), w["id"])
            for w in reg["windows"]
            if w.get("target") == "node115" and not w.get("id", "").startswith(census.WINDOW_PREFIX)
        ]
        for idx, r in enumerate(data["records"]):
            s, e = r["start"], r["end"]
            for a, b, eid in existing_ivs:
                self.assertFalse(s < b and a < e, f"overlap node115-fp-ser3-{idx:04d} vs {eid}")

    def test_nv_replay_keeps_one_owner_and_binds_both_bodies(self):
        start, end = 0x5A80250, 0x5A80369
        interval = (start, end, census.GOSSIP_RECORDS)
        rec, = (r for r in json.loads((PACKET / "records.json").read_bytes())["records"]
                if r["start"] == start)
        offset = rec["source_offset"]
        src = (PACKET / "bodies.bin").read_bytes()[offset:offset + end - start]
        elf = (ROOT / census.TARGET).read_bytes()
        text, *_ = census.load_node115_sections_and_rela(elf)
        off = text["offset"] + start - text["address"]
        tgt = elf[off:off + end - start]
        replay = census.same_gossip_replay
        self.assertTrue(replay(rec, interval, src, tgt, elf, text))
        for iv, source, target in (
            ((start, end - 1, interval[2]), src, tgt),
            ((start, end, "other/records.json"), src, tgt),
            (interval, bytes([src[0] ^ 1]) + src[1:], tgt),
            (interval, src, bytes([tgt[0] ^ 1]) + tgt[1:]),
        ):
            self.assertFalse(replay(rec, iv, source, target, elf, text))

        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        owners = []
        for path in [None, *registry["shards"]]:
            shard = registry if path is None else json.loads((ROOT / path).read_bytes())
            owners.extend(w for w in shard["windows"] if w["target"] == "node115"
                          and w["start"] < end and w["end"] > start)
        owner, = owners
        self.assertEqual((owner["start"], owner["end"], owner["id"]),
                         (start, end, "node115-fp-ser3-node-runtime-5a80250"))
        self.assertEqual(owner["target_body_sha256"], census.sha(tgt))
        prior, = packet_rows(ROOT, [owner], PACKET.name)
        self.assertEqual(prior["evidence"], str(PACKET.relative_to(ROOT) / "records.json"))
        self.assertEqual(prior["source"]["body_sha256"], census.sha(src))
        self.assertEqual(prior["source"]["offset"], offset)

    def test_cli_verify_self_test(self) -> None:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        res = subprocess.run(
            [sys.executable, str(PACKET / "census.py"), "--self-test"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS: RE-001-node115-first-party-serialize-wave3-census", res.stdout)
        self.assertIn("negative_controls=4/4", res.stdout)


if __name__ == "__main__":
    unittest.main()
