"""RE-002 #3929. Replay the compiler evidence across the five reconstructed groups."""
import csv
import hashlib
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py"))["before"]  # owners of that packet"s rows before it moved them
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
        registry["windows"] = before(registry["windows"])
        with (PACKET / "comparisons.tsv").open() as source:
            rows = list(csv.DictReader(source, delimiter="\t"))
        self.assertEqual(len(rows), 234)
        self.assertEqual(len({r["start"] for r in rows}), 234)
        starts = {int(r["start"], 16) for r in rows}
        live = [r for r in registry["windows"] if r["start"] in starts]
        self.assertEqual(len(live), len(starts))
        owners = {w["start"]: w for w in live}
        self.assertEqual(set(owners), starts)
        # Current ownership is independent of the archived candidate lineage.
        for w in live:
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["end"], frames[w["start"]])
            overlaps = [v for v in registry["windows"]
                        if v["target"] == "node115"
                        and v["start"] < w["end"] and w["start"] < v["end"]]
            self.assertEqual([v["id"] for v in overlaps], [w["id"]])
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
            rp = w.get("relocations")
            if rp is None:
                return body, []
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
            candidates = before(json.loads(file.read_bytes())["windows"])
            if tag == "alt-trading-state-json-w2":
                # The census records all 198 compiler candidates. Registration
                # deliberately excludes the 25 equivalent SmallMap-owned ranges.
                base = "research/work-items/RE-010-alt-trading-state-json-trackers-and-value/"
                registered = {w["start"]: w for w in candidates}
                self.assertEqual(len(registered), len(candidates))
                census = json.loads(load(base + "census.json"))
                self.assertEqual(census["target_sha256"], digest(node))
                candidates = [dict(
                    id="alt-trading-json-w2-" + format(r["start"], "x"),
                    start=r["start"], end=r["end"], component=r["component"],
                    dependency=r.get("dependency"), target="node115",
                    target_body_sha256=r["target_body_sha256"],
                    source=dict(path=base + "bodies.bin", offset=r["offset"],
                                length=r["end"] - r["start"], body_sha256=r["body_sha256"]),
                    relocations=dict(path=base + "census.json", pointer=["windows", i, "relocations"]))
                    for i, r in enumerate(census["windows"])]
                self.assertTrue(set(registered) <= {w["start"] for w in candidates})
                for i, candidate in enumerate(candidates):
                    if candidate["start"] in registered:
                        w = registered[candidate["start"]]
                        orig = w
                        while isinstance(orig.get("prior_candidate"), dict) and base not in str(orig.get("source", {}).get("path", "")):
                            orig = orig["prior_candidate"]
                        for key in ("id", "start", "end", "target", "target_body_sha256"):
                            self.assertEqual(w[key], candidate[key])
                        self.assertEqual(orig["relocations"], candidate["relocations"])
                        for key, value in candidate["source"].items():
                            self.assertEqual(orig["source"][key], value)
                        # Attribution remains the reviewed shard's metadata;
                        # the census supplies original compiler facts.
                        candidates[i] = orig
            groups[tag] = {w["start"]: w for w in candidates}
            self.assertEqual(len(groups[tag]), len(candidates))
        self.assertEqual(sum(map(len, groups.values())), len(rows))
        for row in rows:
            a = int(row["start"], 16)
            with self.subTest(start=hex(a)):
                w = groups[row["shard"]][a]
                while isinstance(w.get("prior_candidate"), dict) and w["source"]["body_sha256"] != row["compiler_sha256"]:
                    w = w["prior_candidate"]
                self.assertEqual(w["id"], row["candidate_id"])
                self.assertEqual(frames[a], w["end"])
                target = node[shift+a:shift+frames[a]]
                body, fields = compiler(w)
                self.assertEqual((digest(body), digest(target)), (row["compiler_sha256"], row["target_sha256"]))
                self.assertEqual(w["target_body_sha256"], digest(target))
                current = owners[a]
                self.assertEqual(current["target_body_sha256"], digest(target))
                self.assertEqual((current.get("dependency"), current["component"]),
                                 (w.get("dependency"), w["component"]))
                current_body, current_fields = compiler(current)
                self.assertTrue(compare(current_body, target, current_fields)["relocation_qualified"])
                owner = current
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
