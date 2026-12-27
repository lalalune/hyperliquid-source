"""Verify all external fields from the post-LTO export, including the unplaced set."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items"
PKT = WORK / "RE-002-node115-sysroot-imports-link"
INPUT = WORK / "RE-002-node115-sysroot-residual-census"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402


def sha(value):
    return hashlib.sha256(value).hexdigest()


class SysrootImportPlacements(unittest.TestCase):
    def test_external_fields(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(sha(node), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text, = [s for s in sections(node) if s["name"] == ".text"]
        shift = text["offset"] - text["address"]
        extents = {f["start"]: f["end"] for f in fde_extents(node)[1] if f["section"] == ".text"}
        original = (INPUT / "bodies.bin").read_bytes()
        census = json.loads((INPUT / "census.json").read_bytes())["records"]
        report = json.loads((PKT / "linked-comparison.json").read_bytes())
        proof = json.loads((PKT / "bindings.json").read_bytes())
        fields = json.loads((PKT / "external-symbols.json").read_bytes())
        linked = (PKT / "linked-code.bin").read_bytes()
        self.assertEqual(report["target_sha256"], sha(node))
        entries = {row["id"]: row for row in report["records"]}
        self.assertEqual(len(entries), len(report["records"]))
        enabled = set(entries).union(report["skipped"])
        self.assertEqual((len(enabled), len(report["skipped"])), (1203, 133))
        db = byte_progress.load_registry(ROOT)
        owners = {r["id"]: unfilled(r, DEPENDENCY_WAVES) for r in db["windows"] if r["id"] in enabled}
        self.assertEqual(set(owners), enabled)
        addresses = {r["start"] for r in owners.values()}
        for item in [*proof["outside"].values(), *proof["sysroot"].values(), *proof["oom"]]:
            self.assertNotIn(item["va"], addresses)
        self.assertTrue(addresses.isdisjoint(proof["allocator"].values()))
        bindings = {(k, n): v for k, n, v in proof["bindings"]}
        self.assertEqual(len(bindings), 52)
        refs = {}
        self.assertEqual(len(fields), 439)
        for obj in fields:
            for member in obj["members"]:
                i = member["record"]
                self.assertNotIn(i, refs)
                row = census[i]
                self.assertEqual((obj["harness"], obj["object"]), (row["harness"], row["object"]))
                refs[i] = member["external"]
        self.assertEqual(set(refs), set(range(3221)))
        prior = json.loads((PKT / "previous.json").read_bytes())
        self.assertEqual(len(prior), len(entries))
        for path in ("previous.json", "linked-comparison.json", "linked-code.bin"):
            self.assertEqual(sha((PKT / path).read_bytes()),
                             db["evidence_sha256"][str((PKT / path).relative_to(ROOT))])
        counts = Counter()
        pos = 0
        for index, r in enumerate(report["records"]):
            w = owners[r["id"]]
            # New placements can be stacked. Validate their pinned code and
            # the preserved identity before replaying the original imports.
            while w["evidence"] in {
                "research/work-items/RE-009-i3910-sys40/comparison.json",
                "research/work-items/RE-009-i3910-numeric37/comparison.json",
                "research/work-items/RE-001-i3914-digest-vote-pair-115/clones.json",
            }:
                older = w["prior_candidate"]
                for key in ("id", "target", "component", "dependency", "start", "end", "target_body_sha256"):
                    self.assertEqual(w[key], older[key])
                source = w["source"]
                data = (ROOT / source["path"]).read_bytes()
                self.assertEqual(sha(data), db["evidence_sha256"][source["path"]])
                self.assertEqual(source["length"], w["end"] - w["start"])
                start = source["offset"]
                self.assertEqual(sha(data[start:start+source["length"]]), source["body_sha256"])
                w = older
            if w["id"] == "node115-rsc-458c2b0":
                # Epoch pruning places the remaining calls in the voter-map deque drop.
                self.assertEqual(w["evidence"], "research/work-items/RE-010-node115-i3917-step2-b/records.json")
                self.assertEqual(w["source"]["body_sha256"], r["target_body_sha256"])
                self.assertIsNone(w["relocations"])
                w = w["prior_candidate"]
                self.assertEqual(w["id"], r["id"])
            if w["id"] == "node115-rsc-2486360":
                self.assertEqual(w["evidence"], "research/work-items/"
                                 "RE-012-node115-peer-response-queue/append-link/offline.log")
                self.assertEqual(w["source"]["body_sha256"], r["target_body_sha256"])
                self.assertIsNone(w["relocations"])
                w = w.copy()
                w.update(w.pop("prior_candidate"))
            elif w["evidence"] in {
                "research/work-items/RE-002-node115-hashbrown-residual-splits-link/linked-comparison.json",
                "research/work-items/RE-002-node115-hashbrown-residual-cleanup-splits-link/linked-comparison.json",
                "research/work-items/RE-002-node115-hashbrown-residual-entries-link/linked-comparison.json",
                "research/work-items/RE-002-node115-hashbrown-residual-bulk-link/linked-comparison.json",
                "research/work-items/RE-002-node115-hashbrown-residual-navigation-link/linked-comparison.json",
                "research/work-items/RE-002-node115-hashbrown-residual-sequences-link/linked-comparison.json",
                "research/work-items/RE-002-node115-hashbrown-residual-collect-link/linked-comparison.json",
                "research/work-items/RE-002-node115-hashbrown-residual-sort-link/linked-comparison.json",
                "research/work-items/RE-002-node115-hashbrown-residual-builders-link/linked-comparison.json",
                "research/work-items/RE-002-node115-hashbrown-residual-containers-link/linked-comparison.json",
                "research/work-items/RE-002-node115-hashbrown-residual-folds-link/linked-comparison.json",
            }:
                self.assertIsNone(w["relocations"])
                self.assertEqual(w["source"]["body_sha256"], r["target_body_sha256"])
                self.assertEqual(w["prior_candidate"]["id"], r["id"])
                w = w["prior_candidate"]
            ref = w["source"]
            a, b = r["start"], r["end"]
            self.assertEqual((a, b, b), (w["start"], w["end"], extents[a]))
            i = r["census_index"]
            src = census[i]
            self.assertEqual((a, b), (src["start"], src["end"]))
            off = src["source_offset"]
            raw = original[off:off+b-a]
            copied = bytearray(raw)
            fields_by_offset = {f["offset"]: f for f in src["relocations"]}
            used = []
            for at, kind, name in refs[i]:
                f = fields_by_offset[at]
                self.assertEqual((kind, -4, 4), (f["kind"], f["addend"], f["width"]))
                if (kind, name) not in bindings:
                    continue
                self.assertEqual(copied[at:at+4], bytes(4))
                relative = bindings[kind, name] - (a + at + 4)
                copied[at:at+4] = relative.to_bytes(4, "little", signed=True)
                used.append(at)
            self.assertTrue(used)
            self.assertEqual(used, r["placed"])
            unresolved = [f for f in src["relocations"] if f["offset"] not in used]
            self.assertEqual(unresolved, r["relocations"])
            target = node[a+shift:b+shift]
            if a in {0x246E590, 0x2470E10, 0x2474870}:
                # The adjacent FDEs predict a Location, but rustc left the PC32 field blank.
                field, = unresolved
                at = field["offset"]
                self.assertEqual((field["kind"], at), (2, 831 if a == 0x2474870 else 835))
                self.assertEqual(copied[at:at+4], bytes(4))
                self.assertNotEqual(target[at:at+4], copied[at:at+4])
                self.assertEqual(copied[:at] + copied[at+4:], target[:at] + target[at+4:])
                self.assertEqual(w["relocations"]["pointer"], ["records", index, "relocations"])
                self.assertNotEqual(ref["body_sha256"], sha(target))
            self.assertEqual(sha(raw), r["unlinked_sha256"])
            self.assertEqual(sha(target), r["target_body_sha256"])
            self.assertEqual(w["target_body_sha256"], sha(target))
            self.assertEqual(prior[index]["source"]["body_sha256"], sha(raw))
            self.assertEqual(prior[index]["id"], w["id"])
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
        self.assertEqual(counts, dict(functions=1070, bytes=1185047, placed=8187,
                                      before=1133406, after=1165507, unresolved=5215,
                                      exact=121, exact_bytes=63585))


if __name__ == "__main__":
    unittest.main()
