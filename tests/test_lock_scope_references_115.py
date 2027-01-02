"""Check the compiler inputs, outside bindings, TLS rewrites and retained lock failures."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

from replaced_rows import packet_rows, placed_rows

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry, relaxation_bytes
from elf_index import sections
from fde_extents import fde_extents

PACKET = Path("research/work-items/RE-001-node115-lock-scope-references")
INITIAL = PACKET.parent / "RE-001-node115-foundation-lock-scopes"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return sha256(data).hexdigest()


def disp(data, p):
    return int.from_bytes(data[p:p+4], "little", signed=True)


class LockScopeReferences(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.report = json.loads((ROOT / PACKET / "comparison.json").read_bytes())
        cls.orig = json.loads((ROOT / INITIAL / "records.json").read_bytes())
        cls.raw = bytes.fromhex((ROOT / INITIAL / "rebuilt.hex").read_text(encoding='utf-8'))
        cls.originals = {r["start"]: r for r in cls.orig["records"]}
        cls.compiled = json.loads((ROOT / PACKET / "compiler.json").read_bytes())
        cls.labels = {r["sha256"]: r["labels"] for r in cls.compiled["concrete"]["scopes"]}
        cls.frames = {r["start"]: r for r in fde_extents(cls.node)[1] if r["section"] == ".text"}
        text, = [s for s in sections(cls.node) if s["name"] == ".text"]
        cls.delta = text["offset"] - text["address"]
        db = load_registry(ROOT)
        cls.live = {w["start"]: w for w in db["windows"] if w["target"] == "node115"}
        cls.pins = db["evidence_sha256"]

    def target(self, a, fde, pin):
        self.assertEqual(self.frames[a]["fde"], fde)
        body = self.node[a+self.delta:self.frames[a]["end"]+self.delta]
        self.assertEqual(digest(body), pin)
        return body

    def bindings(self):
        a = self.report["anchor"]
        self.assertEqual(a, 0x29b30c0)
        row = self.originals[a]
        first, = packet_rows(ROOT, [self.live[a]], INITIAL.name)
        self.assertEqual(first["source"]["path"], str(INITIAL / "rebuilt.hex"))
        body = self.target(a, self.report["anchor_fde"], self.report["anchor_sha256"])
        labels = self.labels[row["source_body_sha256"]]
        known = {}
        for f, label in zip(row["relocations"], labels, strict=True):
            k, p = f["kind"], f["offset"]
            d = disp(body, p)
            if k != 22:
                d += a + p + 4
            self.assertEqual(known.setdefault((k, label), d), d)
        self.assertEqual(len(known), 37)
        self.assertEqual([[k, label, d] for (k, label), d in sorted(known.items())], self.report["bindings"])
        self.assertEqual(known[4, "collector"], 0x2343b10)
        self.assertEqual(self.frames[0x2343b10]["end"] - 0x2343b10, 525)
        return known

    def test_placed_operands_and_application_pairs(self):
        self.assertEqual(digest(self.node), NODE)
        self.assertEqual(self.report["target_sha256"], NODE)
        self.assertEqual(self.report["source_records_sha256"], digest((ROOT / INITIAL / "records.json").read_bytes()))
        for name in ("comparison.json", "previous.json", "placed.bin"):
            self.assertEqual(digest((ROOT / PACKET / name).read_bytes()), self.pins[str(PACKET / name)])
        self.assertEqual(len(self.labels), 12)
        self.assertEqual(len(self.compiled["generic"]["scopes"]), 12)
        self.assertFalse(self.labels.keys() & {r["sha256"] for r in self.compiled["generic"]["scopes"]})
        table = self.bindings()
        previous = json.loads((ROOT / PACKET / "previous.json").read_bytes())
        code = (ROOT / PACKET / "placed.bin").read_bytes()
        counts, tls = Counter(), Counter()
        offset = before = after = 0
        exact, calls = [], set()
        anchor = self.report["anchor"]
        self.assertEqual({r["start"] for r in self.report["records"]}, self.originals.keys() - {anchor})
        registered = placed_rows(ROOT, [self.live[r["start"]] for r in self.report["records"]], PACKET.name)
        for i, (r, old, w) in enumerate(zip(self.report["records"], previous, registered, strict=True)):
            a, end = r["start"], r["end"]
            self.assertTrue(end <= anchor or self.frames[anchor]["end"] <= a)
            parent = self.originals[a]
            for k in ("id", "start", "end", "target_body_sha256"):
                self.assertEqual(old[k], w[k])
                self.assertEqual(w[k], r[k])
            self.assertEqual(w["prior_candidate"], dict(path=str(PACKET / "previous.json"), pointer=[i]))
            pos, n = parent["source_offset"], end-a
            src = self.raw[pos:pos+n]
            self.assertEqual(digest(src), r["unlinked_sha256"])
            self.assertEqual(digest(src), old["source"]["body_sha256"])
            self.assertEqual(old["source"]["offset"], pos)
            labels = self.labels[digest(src)]
            body = self.target(a, r["fde"], r["target_body_sha256"])
            linked = code[offset:offset+n]
            self.assertEqual(offset, r["source_offset"])
            self.assertEqual(w["source"]["path"], str(PACKET / "placed.bin"))
            self.assertEqual(w["source"]["offset"], offset)
            self.assertEqual(w["source"]["body_sha256"], digest(linked))
            self.assertEqual(r["source_body_sha256"], digest(linked))
            changed = bytearray(linked)
            clean = bytearray(linked)
            unresolved = []
            payload = []
            for f, label in zip(parent["relocations"], labels, strict=True):
                k, p = f["kind"], f["offset"]
                if (k, label) not in table:
                    self.assertTrue(label.startswith(("_ZN6driver5drive", "_ZN6driver3ret")))
                    self.assertEqual(k, 4)
                    self.assertIn(body[p-1], (0xe8, 0xe9))
                    payload.append(a+p+4+disp(body, p))
                    self.assertEqual(linked[p:p+4], bytes(4))
                    unresolved.append(f)
                    continue
                counts[k] += 1
                actual = disp(linked, p)
                if k == 22:
                    self.assertEqual(relaxation_bytes(src, linked, p, k, f["relaxation"]), set(range(p-3, p)))
                    clean[p-3:p] = src[p-3:p]
                    tls[actual] += 1
                else:
                    actual += a+p+4
                self.assertEqual(actual, table[k, label])
                self.assertEqual(linked[p:p+4], body[p:p+4])
                clean[p:p+4] = bytes(4)
                changed[p:p+4] = (disp(linked, p)+8).to_bytes(4, "little", signed=True)
                self.assertNotEqual(changed[p:p+4], body[p:p+4])
            self.assertEqual(clean, src)
            self.assertEqual(digest(changed), r["shifted_sha256"])
            self.assertEqual(unresolved, r["relocations"])
            self.assertEqual(compare(linked, body, unresolved), r["comparison"])
            self.assertEqual(w["evidence"], str(PACKET / "comparison.json"))
            self.assertEqual(w["relocations"], dict(path=w["evidence"], pointer=["records", i, "relocations"])
                             if unresolved else None)
            if payload:
                self.assertEqual(len(payload), 2)
                self.assertEqual(payload[0], payload[1])
                self.assertIn(payload[0], self.frames)
                calls.add(payload[0])
            else:
                self.assertEqual(linked, body)
                exact.append(a)
            before += sum(x == y for x, y in zip(src, body, strict=True))
            after += sum(x == y for x, y in zip(linked, body, strict=True))
            offset += n
        self.assertEqual((offset, len(code), before, after), (138191, 138191, 119665, 137857))
        self.assertEqual((len(previous), len(calls), exact), (57, 56, [0x29c15b0]))
        self.assertEqual(counts, {2: 1368, 4: 572, 9: 1881, 22: 456})
        self.assertEqual(tls, {-0x1180: 399, -0x488: 57})

    def test_rejected_owned_captures(self):
        failed = (ROOT / PACKET / "rejected.bin").read_bytes()
        owned = INITIAL.parent / "RE-001-node115-foundation-lock-owned" / "rebuilt.hex"
        rebuilt = bytes.fromhex((ROOT / owned).read_text(encoding='utf-8'))
        self.assertEqual(len(failed), 12*2493)
        self.assertEqual(self.report["rejected"].keys(), self.orig["negative"].keys())
        for va, r in self.report["rejected"].items():
            a, i = int(va, 16), r["offset"]
            body = self.target(a, r["fde"], r["target_body_sha256"])
            trial = failed[i:i+2493]
            # The later owned-capture rebuild covers the same FDE as this failed trial.
            current = self.live[a]
            self.assertEqual(current["target_body_sha256"], r["target_body_sha256"])
            # Its operands were placed later. The unplaced rebuild is the oldest candidate.
            prior = current["prior_candidate"]
            while "pointer" not in prior:
                prior = prior["prior_candidate"]
            self.assertEqual(prior["path"], str(INITIAL.parent / "RE-001-i3906-foundation-relocations-wave2/inputs.json"))
            kind, index = prior["pointer"]
            old = json.loads((ROOT / prior["path"]).read_bytes())[kind][index]
            for key in ("id", "start", "end", "target_body_sha256"):
                self.assertEqual(old[key], current[key])
            src = old["source"]
            self.assertEqual(src["path"], str(owned))
            start = src["offset"]
            replacement = rebuilt[start:start + len(body)]
            self.assertEqual(digest(replacement), src["body_sha256"])
            self.assertNotEqual(digest(replacement), r["trial_sha256"])
            self.assertEqual(replacement[28:34], body[28:34])
            self.assertEqual(digest(trial), r["trial_sha256"])
            self.assertEqual(compare(trial, body, r["relocations"]), r["comparison"])
            self.assertFalse(r["comparison"]["relocation_qualified"])
            self.assertEqual(r["comparison"]["non_relocation_difference_offsets"], [31, 32])
            self.assertEqual(trial[28:34], bytes.fromhex("807e20017563"))
            self.assertEqual(body[28:34], bytes.fromhex("807e20007463"))
        # The bypasses agree only on canonical Rust bool inputs.
        self.assertEqual([v for v in range(256) if (v != 1) == (v == 0)], [0, 1])


if __name__ == "__main__":
    unittest.main()
