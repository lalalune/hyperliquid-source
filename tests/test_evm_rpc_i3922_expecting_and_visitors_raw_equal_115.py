import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-evm-rpc-expecting-and-visitors-raw-equal"
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare, load_registry
from elf_index import sections
from verify_packets import parse_manifest, resolved


class TestEvmRpcI3922ExpectingAndVisitorsRawEqual115(unittest.TestCase):
    def test_manifest_sha256(self):
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-evm-rpc-expecting-and-visitors-raw-equal/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'placed.bin', 'previous.json', 'rebuild.py'])
        rows = parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 5)
        for expected_digest, rel in rows:
            target = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(target, f"Unresolved manifest row: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_digest, f"Digest mismatch for {rel}")

    def test_rebuild_check_and_negative_controls_under_dash_O(self):
        proc = subprocess.run(
            [sys.executable, "-B", "-O", str(PACKET / "rebuild.py"), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "CHECK_PASS")
        sm = out["summary"]
        self.assertEqual(sm["windows"], 9)
        self.assertEqual(sm["total_bytes"], 793)
        self.assertEqual(sm["raw_equal_windows_after"], 9)
        self.assertEqual(sm["relocations_placed"], 14)
        self.assertEqual(sm["relocations_remaining"], 0)
        self.assertEqual(sm["shift8_controls_failed"], 14)
        self.assertEqual(sm["jt_shift4_controls_failed"], 2)
        self.assertEqual(sm["bitflip_controls_failed"], 9)
        self.assertEqual(sm["reversibility_verified"], 9)

    def test_every_placed_body_matches_node115_and_reverses_to_compiler_bytes(self):
        doc = json.loads((PACKET / "comparison.json").read_text())
        previous = json.loads((PACKET / "previous.json").read_text())
        placed = (PACKET / "placed.bin").read_bytes()
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        ttext = [s for s in sections(target) if s["name"] == ".text"][0]

        self.assertEqual(len(doc["records"]), 9)
        self.assertEqual(len(previous), 9)
        for rec, prev in zip(doc["records"], previous, strict=True):
            self.assertEqual(rec["id"], prev["id"])
            s, sz = rec["start"], rec["size"]
            tbody = target[
                ttext["offset"] + s - ttext["address"] : ttext["offset"] + s - ttext["address"] + sz
            ]
            pbody = placed[rec["placed_offset"] : rec["placed_offset"] + sz]
            self.assertEqual(pbody, tbody, rec["id"])
            res = compare(pbody, tbody, [])
            self.assertTrue(res["raw_equal"], rec["id"])

            orig_all = (ROOT / prev["source"]["path"]).read_bytes()
            orig_off = prev["source"].get("offset", 0)
            unlinked = orig_all[orig_off : orig_off + sz]
            self.assertEqual(hashlib.sha256(unlinked).hexdigest(), rec["unlinked_body_sha256"])
            patched = bytearray(unlinked)
            for f in rec["fields"]:
                off = f["offset"]
                disp = f["destination"] + f["addend"] - (s + off)
                struct.pack_into("<i", patched, off, disp)
            self.assertEqual(bytes(patched), pbody, rec["id"])

    def test_post_promotion_inline_and_indirect_prior_candidate(self):
        doc = json.loads((PACKET / "comparison.json").read_text())
        packet_rel = "research/work-items/RE-011-i3922-evm-rpc-expecting-and-visitors-raw-equal"
        comp_sha = hashlib.sha256((PACKET / "comparison.json").read_bytes()).hexdigest()
        reg = load_registry(ROOT)
        reg.pop("shards", None)
        by_id = {w["id"]: i for i, w in enumerate(reg["windows"])}

        for idx, rec in enumerate(doc["records"]):
            wid = rec["id"]
            existing = dict(reg["windows"][by_id[wid]])
            orig = existing
            while isinstance(orig.get("prior_candidate"), dict):
                pc = orig["prior_candidate"]
                if set(pc.keys()) == {"path", "pointer"}:
                    val = json.loads((ROOT / pc["path"]).read_text())
                    for k in pc["pointer"]:
                        val = val[k]
                    pc = val
                merged = {k: v for k, v in orig.items() if k != "prior_candidate"}
                merged.update(pc)
                orig = merged
            if idx % 2 == 0:
                prior = {
                    "source": orig["source"],
                    "source_kind": orig["source_kind"],
                    "boundary_basis": orig["boundary_basis"],
                    "evidence": orig["evidence"],
                    "relocations": orig.get("relocations"),
                }
            else:
                prior = {
                    "path": f"{packet_rel}/previous.json",
                    "pointer": [idx],
                }
            promoted = {
                "id": existing["id"],
                "label": existing["label"],
                "component": existing["component"],
                "target": existing["target"],
                "start": existing["start"],
                "end": existing["end"],
                "target_body_sha256": existing["target_body_sha256"],
                "source": {
                    "path": f"{packet_rel}/placed.bin",
                    "encoding": "binary",
                    "offset": rec["placed_offset"],
                    "length": rec["size"],
                    "body_sha256": rec["placed_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild with independent RELA placement",
                "boundary_basis": existing["boundary_basis"],
                "evidence": f"{packet_rel}/comparison.json",
                "evidence_sha256": comp_sha,
                "relocations": [],
                "prior_candidate": prior,
            }
            reg["windows"][by_id[wid]] = promoted

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=True) as tmp:
            json.dump(reg, tmp)
            tmp.flush()
            proc = subprocess.run(
                [sys.executable, "-B", "-O", str(PACKET / "rebuild.py"), "--check", "--registry", tmp.name],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=True,
            )
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "CHECK_PASS")
        self.assertEqual(out["summary"]["raw_equal_windows_after"], 9)


if __name__ == "__main__":
    unittest.main()
