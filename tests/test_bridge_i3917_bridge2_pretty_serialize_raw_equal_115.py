import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-bridge2-pretty-serialize-raw-equal"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]

from byte_progress import load_registry
from elf_index import sections
from replaced_rows import ReplacedRows
from verify_packets import parse_manifest, resolved


class TestBridgeI3917Bridge2PrettySerializeRawEqual115(unittest.TestCase):
    def test_manifest_sha256(self):
        rows = parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertEqual({name.strip() for _, name in rows}, {'README.md', 'comparison.json', 'placed.bin', 'previous.json', 'rebuild.py', 'reserve_candidates.json'})
        for digest, rel in rows:
            target = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(target, rel)
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), digest, rel)

    def test_rebuild_check(self):
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py"), "--check"],
                              cwd=str(ROOT), capture_output=True, text=True, check=True)
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "CHECK_PASS")
        sm = out["summary"]
        self.assertEqual((sm["windows"], sm["total_bytes"], sm["relocations_placed"]), (1, 814, 33))
        self.assertEqual(sm["raw_equal_bytes_after"], 814)
        self.assertEqual(sm["relocations_remaining"], 0)
        self.assertEqual(sm["shift8_controls_failed"], 33)
        self.assertEqual(sm["alternative_candidate_controls_failed"], 2301358)

    def test_placed_bodies_match_target_and_reverse(self):
        doc = json.loads((PACKET / "comparison.json").read_text())
        prev = json.loads((PACKET / "previous.json").read_text())
        placed = (PACKET / "placed.bin").read_bytes()
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text = [s for s in sections(target) if s["name"] == ".text"][0]
        loaded = load_registry(ROOT)
        chain, registry = ReplacedRows(ROOT, loaded), {w["id"]: w for w in loaded["windows"]}
        for rec, p in zip(doc["records"], prev, strict=True):
            s, sz = rec["start"], rec["size"]
            o = text["offset"] + s - text["address"]
            body = placed[rec["placed_offset"]:rec["placed_offset"] + sz]
            self.assertEqual(body, target[o:o + sz], rec["id"])
            src = (ROOT / p["source"]["path"]).read_bytes()[p["source"]["offset"]:p["source"]["offset"] + sz]
            self.assertEqual(hashlib.sha256(src).hexdigest(), rec["unlinked_body_sha256"])
            patched = bytearray(src)
            for f in rec["fields"]:
                struct.pack_into("<i", patched, f["offset"], f["destination"] + f["addend"] - (s + f["offset"]))
            self.assertEqual(bytes(patched), body, rec["id"])
            row = chain.pinned(registry[rec["id"]], lambda w: w["evidence"].startswith(PACKET.relative_to(ROOT).as_posix() + "/"))
            self.assertIsNone(row["relocations"], rec["id"])


if __name__ == "__main__":
    unittest.main()
