"""RE-002 #3929. Replay the compiler evidence across the five reconstructed groups."""
import csv
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-fork-reader-replay"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from elf_index import sections
from fde_extents import fde_extents


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


class ForkReaderReplay(unittest.TestCase):
    def test_compiler_sources_and_shared_owners(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(digest(node), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text, = [s for s in sections(node) if s["name"] == ".text"]
        shift = text["offset"] - text["address"]
        frames = {f["start"]: f["end"] for f in fde_extents(node)[1] if f["section"] == ".text"}
        registry = load_registry(ROOT)
        with (PACKET / "comparisons.tsv").open() as source:
            rows = list(csv.DictReader(source, delimiter="\t"))
        self.assertEqual(len(rows), 234)
        self.assertEqual(len({r["start"] for r in rows}), 234)
        starts = {int(r["start"], 16) for r in rows}
        live = [r for r in registry["windows"] if r["start"] in starts]
        self.assertEqual(len(live), len(starts))
        owners = {w["start"]: w for w in live}
        archives = {}
        records = {}

        def load(name):
            if name not in archives:
                data = (ROOT / name).read_bytes()
                self.assertEqual(digest(data), registry["evidence_sha256"][name])
                archives[name] = data
            return archives[name]

        def compiler(w):
            ref = w["source"]
            pos = ref["offset"]
            body = load(ref["path"])[pos:pos + ref["length"]]
            self.assertEqual(digest(body), ref["body_sha256"])
            rp = w["relocations"]
            name = rp["path"]
            if name not in records:
                records[name] = json.loads(load(name))
            group, index, key = rp["pointer"]
            owner = records[name][group][index]
            self.assertEqual((owner["start"], owner["end"]), (w["start"], w["end"]))
            self.assertEqual(owner.get("source_offset", owner.get("offset")), pos)
            self.assertEqual(owner.get("source_body_sha256", owner.get("body_sha256")), digest(body))
            fields = [dict(offset=f["offset"], width=f.get("width", 4),
                           kind=f.get("kind", f.get("type")), addend=f["addend"]) for f in owner[key]]
            for f in fields:
                off = f["offset"]
                self.assertEqual((f["width"], body[off:off + 4]), (4, bytes(4)))
            return body, sorted(fields, key=lambda f: f["offset"])

        groups = {}
        for tag in {r["shard"] for r in rows}:
            file = ROOT / "research/byte-windows" / (tag + ".json")
            groups[tag] = {w["start"]: w for w in json.loads(file.read_bytes())["windows"]}
        self.assertEqual(sum(map(len, groups.values())), len(rows))
        for row in rows:
            a = int(row["start"], 16)
            with self.subTest(start=hex(a)):
                w = groups[row["shard"]][a]
                self.assertEqual(w["id"], row["candidate_id"])
                self.assertEqual(frames[a], w["end"])
                target = node[shift+a:shift+frames[a]]
                body, fields = compiler(w)
                self.assertEqual((digest(body), digest(target)), (row["compiler_sha256"], row["target_sha256"]))
                owner = owners[a]
                while owner["id"] != row["registered_id"] or owner["source"]["body_sha256"] != digest(body):
                    owner = owner["prior_candidate"]
                self.assertEqual((owner["start"], owner["end"], owner["target_body_sha256"]),
                                 (a, frames[a], digest(target)))
                self.assertEqual((owner.get("dependency"), owner["component"]),
                                 (w.get("dependency"), w["component"]))
                self.assertEqual(compiler(owner), (body, fields))
                result = compare(body, target, fields)
                self.assertTrue(result["relocation_qualified"])
                self.assertFalse(result["raw_equal"])
                self.assertEqual((len(body), result["raw_equal_bytes"], result["equal_non_relocation_bytes"],
                                  len(fields)), tuple(int(row[k]) for k in ("bytes", "raw_equal", "literal", "fields")))
                bad = bytes([body[0] ^ 1]) + body[1:]
                self.assertFalse(compare(bad, target, fields)["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
