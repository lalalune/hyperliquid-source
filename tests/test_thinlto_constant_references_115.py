"""Reconstruct every newly linked field, including checks of the separate witnesses."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items"
PACKET = WORK / "RE-002-node115-thinlto-constant-references"
PRIOR = WORK / "RE-002-node115-thinlto-external-slots-link"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(data):
    return sha256(data).hexdigest()


class ConstantReferences(unittest.TestCase):
    def test_references(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(sha(node), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        sec = {s["name"]: s for s in sections(node)}
        slide = sec[".text"]["offset"] - sec[".text"]["address"]
        frames = {f["start"]: f["end"] for f in fde_extents(node)[1] if f["section"] == ".text"}

        def part(name):
            s = sec[name]
            return node[s["offset"]:s["offset"]+s["size"]]

        rel = {a: b for a, kind, b in struct.iter_unpack("<QQq", part(".rela.dyn")) if kind == 8}
        got = sec[".got"]
        slots = defaultdict(list)
        for k, v in rel.items():
            if got["address"] <= k < got["address"] + got["size"]:
                slots[v].append(k)
        ro = part(".rodata")
        data = part(".data.rel.ro")
        original = (PRIOR / "linked-code.bin").read_bytes()
        old = {r["id"]: r for r in json.loads((PRIOR / "linked-comparison.json").read_bytes())["records"]}
        report = json.loads((PACKET / "linked-comparison.json").read_bytes())
        linked = (PACKET / "linked-code.bin").read_bytes()
        db = load_registry(ROOT)
        windows = {w["id"]: w for w in db["windows"]}
        for file in ("linked-comparison.json", "linked-code.bin"):
            path = PACKET / file
            self.assertEqual(db["evidence_sha256"][str(path.relative_to(ROOT))], sha(path.read_bytes()))
        self.assertEqual(report["target_sha256"], sha(node))
        self.assertEqual(len(report["peers"]), 24)
        self.assertEqual(len(report["records"]), 456)
        self.assertEqual(report["candidates"], 1513)
        measured = {r["start"] for r in report["records"]}
        self.assertEqual(len(measured), len(report["records"]))
        self.assertTrue(measured.isdisjoint(report["excluded"]))
        census = []
        for wave in ("std-vendor", "wave2", "wave3", "wave4", "wave5"):
            path = WORK / ("RE-002-node115-thinlto-" + wave + "-census/census.json")
            census.extend(json.loads(path.read_bytes())["records"])
        peers = {}
        for name, refs in report["peers"].items():
            self.assertTrue(name.startswith("anon.") and ".llvm." in name)
            self.assertGreaterEqual(len({i for i, _, _ in refs}), 2)
            sites = set()
            for i, off, addend in refs:
                w = census[i]
                a = w["start"]
                self.assertNotIn(a, measured)
                self.assertEqual(frames[a], w["end"])
                self.assertEqual(sha(node[a+slide:w["end"]+slide]), w["target_body_sha256"])
                disp, = struct.unpack_from("<i", node, a + slide + off)
                sites.add(a + off + disp - addend)
            self.assertEqual(len(sites), 1)
            peers[name] = sites.pop()
        counts, types = Counter(), Counter()
        position = 0
        for index, r in enumerate(report["records"]):
            a, b = r["start"], r["end"]
            w = windows[r["id"]]
            while w["evidence"] != str((PACKET / "linked-comparison.json").relative_to(ROOT)):
                w = w["prior_candidate"]
            # Compact prior candidates retain source data but omit the shared target bounds.
            if "start" not in w and "end" not in w:
                live = windows[r["id"]]
                prior = w["prior_candidate"]
                for row in (live, prior):
                    self.assertEqual((row["id"], row["target_body_sha256"]), (r["id"], r["target_body_sha256"]))
                self.assertEqual((prior["start"], prior["end"], w["source"]["length"]), (a, b, b-a))
                w = dict(w, start=live["start"], end=live["end"])
            self.assertEqual((w["start"], w["end"], frames[a]), (a, b, b))
            prev = old[r["id"]]
            self.assertEqual(w["prior_candidate"]["source"]["body_sha256"], prev["source_body_sha256"])
            off = prev["source_offset"]
            buf = bytearray(original[off:off+b-a])
            self.assertEqual(sha(buf), r["prior_sha256"])
            target = node[a+slide:b+slide]
            self.assertEqual(sha(target), r["target_body_sha256"])
            self.assertEqual(r["before"], sum(x == y for x, y in zip(target, buf)))
            mask = {f["offset"]: f for f in prev["relocations"]}
            for f in r["fields"]:
                at, kind, add = f["offset"], f["kind"], f["addend"]
                field = mask.pop(at)
                self.assertEqual((kind, add, 4), (field["kind"], field["addend"], field["width"]))
                self.assertEqual(buf[at:at+4], bytes(4))
                dest = f["va"]
                types[f["basis"]] += 1
                if f["basis"] == "anonymous":
                    self.assertEqual(peers[f["name"]], dest)
                elif f["basis"] == "helper":
                    helper = f["start"]
                    self.assertNotIn(helper, measured)
                    self.assertEqual(frames[helper], helper + f["length"])
                    raw = bytearray(node[slide+helper:slide+frames[helper]])
                    for j in f["masked"]:
                        raw[j:j+4] = bytes(4)
                    self.assertEqual(sha(raw), f["sha256"])
                    self.assertEqual([dest], slots[helper] if kind == 9 else [helper])
                else:
                    self.assertIn(f["basis"], ("literal", "descriptor"))
                    loc = dest
                    if f["basis"] == "descriptor":
                        loc = rel[dest]
                        self.assertEqual(loc, f["data"])
                        j = dest - sec[".data.rel.ro"]["address"]
                        self.assertEqual(data[j+8:j+24].hex(), f["suffix"])
                        self.assertEqual(int.from_bytes(data[j+8:j+16], "little"), f["length"])
                    j = loc - sec[".rodata"]["address"]
                    self.assertGreaterEqual(j, 0)
                    key = ro[j:j+f["length"]]
                    self.assertEqual(sha(key), f["sha256"])
                    if f["basis"] == "literal":
                        self.assertEqual((ro.find(key), ro.rfind(key)), (j, j))
                buf[at:at+4] = (dest + add - a - at).to_bytes(4, "little", signed=True)
                self.assertEqual(buf[at:at+4], target[at:at+4])
            self.assertEqual(list(mask.values()), r["relocations"])
            self.assertEqual(w["relocations"], dict(path=w["evidence"], pointer=["records", index, "relocations"])
                             if mask else None)
            self.assertEqual(buf, linked[position:position+b-a])
            self.assertEqual((r["source_offset"], w["source"]["offset"]), (position, position))
            self.assertEqual(sha(buf), w["source"]["body_sha256"])
            self.assertEqual(sha(buf), r["source_body_sha256"])
            self.assertEqual(buf == target, not mask)
            after = sum(x == y for x, y in zip(target, buf))
            self.assertEqual(after, r["after"])
            self.assertGreater(after, r["before"])
            self.assertTrue(compare(buf, target, r["relocations"])["relocation_qualified"])
            buf[r["fields"][0]["offset"]] ^= 1
            self.assertFalse(compare(buf, target, r["relocations"])["relocation_qualified"])
            position += b-a
            counts.update(functions=1, bytes=b-a, placed=len(r["fields"]), unresolved=len(mask),
                          before=r["before"], after=after, exact=int(not mask), exact_bytes=0 if mask else b-a)
        self.assertEqual(position, len(linked))
        self.assertEqual(types, report["by_basis"])
        self.assertEqual(counts, report["summary"])
        self.assertEqual(counts, dict(functions=456, bytes=373014, placed=1419, unresolved=3925,
                                      before=352916, after=358329, exact=5, exact_bytes=832))


if __name__ == "__main__":
    unittest.main()
