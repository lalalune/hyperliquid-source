"""RE-001 3906: node 115 base/src/l1_map/entry.rs wave 2 windows (0x2423f70, 0x3f189f0)."""
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-l1map-entry-wave2"
NODE = ROOT / "artifacts/node/115/hl-node"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class L1MapEntryWave2(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-l1map-entry-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/lib.rs', 'offline.log', 'replay.py', 'windows.json'])
        rows = [l.split() for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual(len(rows), 8)
        for digest, rel in rows:
            self.assertEqual(sha((PACKET / rel).read_bytes()), digest, rel)

    def test_bodies_match_target_outside_relocations(self):
        doc = json.loads((PACKET / "windows.json").read_text())
        bodies = (PACKET / "bodies.bin").read_bytes()
        image = NODE.read_bytes()
        self.assertEqual(sha(image), doc["target_sha256"])
        self.assertEqual([(r["start"], r["end"]) for r in doc["records"]],
                         [(0x2423f70, 0x24240AF), (0x3F189F0, 0x3F18B93)])
        total = 0
        for r in doc["records"]:
            n = r["end"] - r["start"]
            src = bodies[r["source_offset"]:r["source_offset"] + n]
            tgt = image[r["start"] - 0x1000:r["end"] - 0x1000]
            self.assertEqual(sha(src), r["source_body_sha256"])
            self.assertEqual(sha(tgt), r["target_body_sha256"])
            mask = set(x["offset"] + i for x in r["relocations"] for i in range(x["width"]))
            for i in range(n):
                if i not in mask:
                    self.assertEqual(src[i], tgt[i], hex(r["start"] + i))
            dests = [r["start"] + x["offset"] + 4 + int.from_bytes(tgt[x["offset"]:x["offset"] + 4], "little", signed=True)
                     for x in r["relocations"]]
            self.assertEqual([hex(d) for d in dests], r["target_destinations"])
            total += n
        self.assertEqual(total, 738)
        self.assertEqual(sum(len(r["relocations"]) for r in doc["records"]), 11)

    def test_registered_once(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text())
        ids = [w["id"] for w in shard["windows"] if "l1map-entry-w2" in w["id"]]
        self.assertEqual(sorted(ids), ["node115-foundation-l1map-entry-w2-2423f70",
                                       "node115-foundation-l1map-entry-w2-3f189f0"])
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for f in ("bodies.bin", "windows.json"):
            rel = "research/work-items/RE-001-node115-foundation-l1map-entry-wave2/" + f
            self.assertEqual(pins[rel], sha((ROOT / rel).read_bytes()))


if __name__ == "__main__":
    unittest.main()
