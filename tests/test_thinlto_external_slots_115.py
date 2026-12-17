"""Verify all external fields from the post-LTO export, including the unplaced set."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items"
PKT = WORK / "RE-002-node115-thinlto-external-slots-link"
WAVES = ("std-vendor", "wave2", "wave3", "wave4", "wave5")
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(value):
    return hashlib.sha256(value).hexdigest()


class ThinLTOExternalSlots(unittest.TestCase):
    def test_external_fields(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(sha(node), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text, = [s for s in sections(node) if s["name"] == ".text"]
        shift = text["offset"] - text["address"]
        extents = {f["start"]: f["end"] for f in fde_extents(node)[1] if f["section"] == ".text"}
        report = json.loads((PKT / "linked-comparison.json").read_bytes())
        proof = json.loads((PKT / "bindings.json").read_bytes())
        fields = json.loads((PKT / "external-symbols.json").read_bytes())
        linked = (PKT / "linked-code.bin").read_bytes()
        self.assertEqual(report["target_sha256"], sha(node))
        census, blobs = [], {}
        for tag in WAVES:
            p = WORK / ("RE-002-node115-thinlto-" + tag + "-census")
            metadata = (p / "census.json").read_bytes()
            blobs[tag] = (p / "bodies.bin").read_bytes()
            self.assertEqual([sha(metadata), sha(blobs[tag])], report["inputs"][tag])
            for j, r in enumerate(json.loads(metadata)["records"]):
                census.append(dict(r, wave=tag, index=j))
        entries = {row["id"]: row for row in report["records"]}
        self.assertEqual(len(entries), len(report["records"]))
        enabled = set(entries).union(report["skipped"])
        self.assertEqual((len(enabled), len(report["skipped"])), (1773, 206))
        db = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        owners = {r["id"]: r for r in db["windows"] if r["id"] in enabled}
        self.assertEqual(set(owners), enabled)
        addresses = {r["start"] for r in owners.values()}
        for item in [*proof["outside"].values(), *proof["sysroot"].values(), *proof["oom"]]:
            self.assertNotIn(item["va"], addresses)
        self.assertTrue(addresses.isdisjoint(proof["allocator"].values()))
        bindings = {(k, n): v for k, n, v in proof["bindings"]}
        self.assertEqual(len(bindings), 177)
        refs = {}
        self.assertEqual(len(fields), 541)
        for obj in fields:
            for member in obj["members"]:
                i = member["record"]
                self.assertNotIn(i, refs)
                row = census[i]
                self.assertEqual(obj["object"], row["cgu"])
                refs[i] = member["external"]
        self.assertEqual(set(refs), set(range(3423)))
        self.assertEqual(len(report["excluded"]), 29)
        self.assertTrue(enabled.isdisjoint(report["excluded"]))
        self.assertEqual(len(proof["peers"]), 28)
        self.assertEqual(len({p["name"] for p in proof["peers"]}), 28)
        for p in proof["peers"]:
            name = p["name"]
            self.assertTrue(name.startswith("_R"))
            self.assertEqual(bindings[9, name], p["slot"])
            self.assertGreaterEqual(len({i for i, at in p["refs"]}), 2)
            for i, at in p["refs"]:
                row = census[i]
                a, b = row["start"], row["end"]
                self.assertNotIn(a, addresses)
                self.assertEqual(b, extents[a])
                target = node[shift+a:shift+b]
                self.assertEqual(sha(target), row["target_body_sha256"])
                addend, = [d for off, k, symbol, d in refs[i] if (off, k, symbol) == (at, 9, name)]
                disp = int.from_bytes(target[at:at+4], "little", signed=True)
                self.assertEqual(a + at + disp - addend, p["slot"])
        for path in ("external-symbols.json", "bindings.json", "linked-comparison.json", "linked-code.bin"):
            self.assertEqual(sha((PKT / path).read_bytes()),
                             db["evidence_sha256"][str((PKT / path).relative_to(ROOT))])
        counts = Counter()
        pos = 0
        for index, r in enumerate(report["records"]):
            w = owners[r["id"]]
            while w["evidence"] != str((PKT / "linked-comparison.json").relative_to(ROOT)):
                w = w["prior_candidate"]
            ref = w["source"]
            a, b = r["start"], r["end"]
            self.assertEqual((a, b, b), (w["start"], w["end"], extents[a]))
            i = r["record"]
            src = census[i]
            self.assertEqual((a, b), (src["start"], src["end"]))
            off = src["source_offset"]
            self.assertEqual((r["wave"], r["index"]), (src["wave"], src["index"]))
            raw = blobs[src["wave"]][off:off+b-a]
            copied = bytearray(raw)
            fields_by_offset = {f["offset"]: f for f in src["relocations"]}
            used = []
            for at, kind, name, addend in refs[i]:
                f = fields_by_offset[at]
                self.assertEqual((kind, addend, 4), (f["kind"], f["addend"], f["width"]))
                if (kind, name) not in bindings:
                    continue
                self.assertEqual(copied[at:at+4], bytes(4))
                relative = bindings[kind, name] + addend - (a + at)
                copied[at:at+4] = relative.to_bytes(4, "little", signed=True)
                used.append(at)
            self.assertTrue(used)
            self.assertEqual(used, r["placed"])
            unresolved = [f for f in src["relocations"] if f["offset"] not in used]
            self.assertEqual(unresolved, r["relocations"])
            target = node[a+shift:b+shift]
            self.assertEqual(sha(raw), r["unlinked_sha256"])
            self.assertEqual(sha(target), r["target_body_sha256"])
            self.assertEqual(w["target_body_sha256"], sha(target))
            self.assertEqual(w['prior_candidate']["source"]["body_sha256"], sha(raw))
            self.assertEqual(w['prior_candidate']["id"], w["id"])
            self.assertEqual(w["evidence"], str((PKT / "linked-comparison.json").relative_to(ROOT)))
            self.assertEqual((ref["offset"], ref["length"]), (pos, b-a))
            self.assertEqual(ref["path"], str((PKT / "linked-code.bin").relative_to(ROOT)))
            self.assertEqual((r["source_offset"], r["source_body_sha256"]), (pos, sha(copied)))
            self.assertEqual(ref["body_sha256"], sha(copied))
            self.assertEqual(linked[pos:pos+b-a], copied)
            pos += b-a
            expected = {"path": w["evidence"], "pointer": ["records", index, "relocations"]}
            self.assertEqual(w["relocations"], expected if unresolved else None)
            before = sum(x == y for x, y in zip(raw, target))
            after = sum(x == y for x, y in zip(copied, target))
            self.assertEqual((r["before"], r["after"]), (before, after))
            self.assertEqual(not unresolved, copied == target)
            self.assertTrue(byte_progress.compare(copied, target, unresolved)["relocation_qualified"])
            # One independently moved call in every body must fail the surviving masks.
            copied[used[-1]] ^= 1
            self.assertFalse(byte_progress.compare(copied, target, unresolved)["relocation_qualified"])
            counts.update(before=before, after=after, functions=1, bytes=b-a, placed=len(used),
                          unresolved=len(unresolved), exact=int(not unresolved),
                          exact_bytes=0 if unresolved else b-a)
        self.assertEqual(pos, len(linked))
        self.assertEqual(counts, report["summary"])
        self.assertEqual(counts, dict(functions=1567, bytes=870026, placed=9184,
                                      before=793162, after=828503, unresolved=11261,
                                      exact=28, exact_bytes=5596))


if __name__ == "__main__":
    unittest.main()
