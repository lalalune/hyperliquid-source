from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress

TARGET_ELF = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = ROOT / "research/work-items/RE-005-node115-vote-msgpack-serializers"
SHARD = ROOT / "research/byte-windows/fp-action-wire-vl1v-pretty-json.json"
START = 0x50CEE10
END = 0x50D037B


def _v2o(elf_path: Path, va: int) -> int:
    out = subprocess.check_output(["readelf", "-lW", str(elf_path)], text=True)
    for line in out.splitlines():
        if line.strip().startswith("LOAD"):
            p = line.split()
            off, vaddr, filesz = int(p[1], 16), int(p[2], 16), int(p[4], 16)
            if vaddr <= va < vaddr + filesz:
                return off + (va - vaddr)
    raise ValueError(f"VA {hex(va)} not in PT_LOAD")


class TestActionWireVl1vPrettyJson50cee10(unittest.TestCase):
    def test_exact_match_and_negative_controls(self) -> None:
        elf = TARGET_ELF.read_bytes()
        self.assertEqual(hashlib.sha256(elf).hexdigest(), TARGET_SHA256)
        shard_doc = json.loads(SHARD.read_text(encoding='utf-8'))
        self.assertEqual(shard_doc["schema_version"], 1)
        self.assertEqual(len(shard_doc["windows"]), 1)
        w = shard_doc["windows"][0]
        self.assertEqual(w["id"], "node115-vote-msgpack-50cee10")
        self.assertEqual(w["component"], "action-wire")
        self.assertEqual((w["start"], w["end"]), (START, END))

        rec = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        bodies = (PACKET / "bodies.bin").read_bytes()
        pkt_bin = str((PACKET / "bodies.bin").relative_to(ROOT))
        orig = w
        while orig["source"]["path"] != pkt_bin and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual(orig["source"]["path"], pkt_bin)
        src = bodies[orig["source"]["offset"] : orig["source"]["offset"] + orig["source"]["length"]]
        self.assertEqual(len(src), END - START)
        self.assertEqual(hashlib.sha256(src).hexdigest(), orig["source"]["body_sha256"])

        off = _v2o(TARGET_ELF, START)
        tgt = elf[off : off + (END - START)]
        self.assertEqual(hashlib.sha256(tgt).hexdigest(), w["target_body_sha256"])

        ptr = orig["relocations"]["pointer"]
        rels = rec[ptr[0]][ptr[1]][ptr[2]]
        self.assertEqual(len(rels), 151)

        res = byte_progress.compare(src, tgt, rels)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["bytes"], 5483)
        self.assertEqual(res["raw_equal_bytes"], 4934)
        self.assertEqual(res["non_relocation_bytes"], 4879)
        self.assertEqual(res["equal_non_relocation_bytes"], 4879)
        self.assertEqual(res["non_relocation_difference_offsets"], [])

        # Negative control 1: flip non-relocation bytes (every 13th byte -> 375+ checks)
        rel_mask = {o for r in rels for o in range(r["offset"], r["offset"] + r.get("width", 4))}
        non_rel_positions = [i for i in range(len(src)) if i not in rel_mask]
        self.assertEqual(len(non_rel_positions), 4879)
        for pos in non_rel_positions[::13]:
            mut = bytearray(src)
            mut[pos] ^= 1
            mres = byte_progress.compare(bytes(mut), tgt, rels)
            self.assertFalse(mres["relocation_qualified"])

        # Negative control 2: drop every single relocation individually
        for idx in range(len(rels)):
            sub = rels[:idx] + rels[idx + 1 :]
            mres = byte_progress.compare(src, tgt, sub)
            self.assertFalse(mres["relocation_qualified"])

        # Negative control 3: swap with compact JSON model (wrong size/body)
        compact_m = next(m for m in rec["models"] if m["kind"] == "json" and len(m["body"]) // 2 == 5115)
        self.assertNotEqual(len(compact_m["body"]) // 2, len(tgt))

    def test_registry_loads_and_binds_window(self) -> None:
        reg = byte_progress.load_registry(ROOT)
        hits = [w for w in reg["windows"] if w["id"] == "node115-vote-msgpack-50cee10"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["start"], START)
        self.assertEqual(hits[0]["end"], END)


if __name__ == "__main__":
    unittest.main()
