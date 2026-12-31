"""Verification and negative controls for RE-002-i3929-tokio-rayon-vtable-census."""
import hashlib
import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-tokio-rayon-vtable-census"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_tr_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TokioRayonVtableCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-tokio-rayon-vtable-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_tr/Cargo.toml', 'harness/bin_tr/src/main.rs', 'harness/lib_tr/Cargo.toml', 'harness/lib_tr/src/lib.rs', 'licenses.json', 'offline.log'])
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 10)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, rel)

    def test_harness_safety_licenses_and_attribution(self):
        for rel in ("harness/lib_tr/src/lib.rs", "harness/bin_tr/src/main.rs"):
            src = (PACKET / rel).read_text()
            self.assertIn("#![forbid(unsafe_code)]", src)
            self.assertNotIn("unsafe ", src)
        licenses = json.loads((PACKET / "licenses.json").read_text())
        self.assertGreaterEqual(len(licenses), 10)
        for pkg, lic in licenses.items():
            self.assertNotEqual(lic, "UNKNOWN", pkg)
            self.assertNotIn("GPL", lic, pkg)
        self.assertEqual(self.doc["window_count"], 178)
        self.assertEqual(self.doc["total_bytes"], 79058)
        self.assertEqual(self.doc["raw_equal_bytes"], 67165)
        self.assertEqual(self.doc["rejected_first_party_location"], 0)
        for r in self.doc["records"]:
            self.assertEqual(r["dependency"], "vendored-crates")
            self.assertEqual(r["component"], "foundation")
            self.assertNotIn("drop_in_place", r["source_symbol"])
            self.assertNotIn("hl_i3929_tr_", r["source_symbol"])

    def test_placements_cover_the_census(self):
        original = {r["id"]: r for r in self.doc["records"]}
        registered = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"]
                      if w["id"] in original}
        covered = set()
        counts = {"task-deallocation": 36, "task-harness": 56, "task-polls": 21,
                  "task-raw-shutdown": 5, "task-cell": 3, "rayon-crossbeam": 7,
                  "rayon-jobs": 8, "rayon-left": 10, "rayon-right": 10,
                  "rayon-workers": 15, "rayon-joins": 7}
        relaxations = {"4c8b25": "49c7c4", "488b05": "48c7c0",
                       "48033d": "488dbf", "4c8b3d": "49c7c7"}
        fields = total = unlinked = 0
        for tag, expected in counts.items():
            packet = PACKET.parent / f"RE-002-node115-tokio-{tag}-link"
            doc = json.loads((packet / "linked-comparison.json").read_bytes())
            code = (packet / "linked-code.bin").read_bytes()
            self.assertEqual(doc["target_sha256"], TARGET_SHA256)
            self.assertEqual(hashlib.sha256(code).hexdigest(), doc["code_sha256"])
            self.assertEqual(len(doc["records"]), expected)
            for result in doc["records"]:
                uid = result["id"]
                self.assertNotIn(uid, covered)
                covered.add(uid)
                orig, window = original[uid], registered[uid]
                self.assertEqual(window["dependency"], "vendored-crates")
                self.assertEqual(window["prior_candidate"]["source"]["body_sha256"], orig["source_body_sha256"])
                self.assertEqual(window["source"]["path"], str((packet / "linked-code.bin").relative_to(ROOT)))
                self.assertEqual(window["source"]["offset"], result["offset"])
                self.assertIsNone(window["relocations"])
                start, n = orig["start"], orig["source_body_len"]
                offset = self.text["offset"] + start - self.text["address"]
                actual = self.target[offset:offset+n]
                src = orig["source_offset"]
                body = bytearray(self.bodies[src:src+n])
                self.assertEqual(hashlib.sha256(body).hexdigest(), orig["source_body_sha256"])
                unlinked += sum(a == b for a, b in zip(body, actual, strict=True))
                build, = result["builds"]
                for field, rel in zip(build["fields"], orig["relocations"], strict=True):
                    p, kind, _, dest, add = field
                    self.assertEqual((p, kind, add), (rel["offset"], rel["kind"], rel["addend"]))
                    self.assertEqual(body[p:p+4], bytes(4))
                    if kind == 22:  # GOTTPOFF relaxation
                        before = body[p-3:p].hex()
                        if orig["crate"] == "tokio":
                            self.assertEqual((before, dest), ("4c8b25", -4400))
                        else:
                            self.assertIn(dest, (-1160, -1416))
                            self.assertNotEqual(before, "4c8b25")
                        self.assertEqual(add, -4)
                        body[p-3:p] = bytes.fromhex(relaxations[before])
                        value = dest
                    elif kind == 23:  # TPOFF32
                        self.assertEqual(dest, -1120)
                        value = dest + add
                    else:
                        self.assertIn(kind, (2, 4, 9))
                        value = dest + add - start - p
                    struct.pack_into("<i", body, p, value)
                    fields += 1
                self.assertEqual(body, code[result["offset"]:result["offset"]+n])
                self.assertEqual(body, actual)
                self.assertEqual(hashlib.sha256(body).hexdigest(), window["target_body_sha256"])
                total += n
        self.assertEqual(covered, set(original))
        self.assertEqual((len(covered), fields, unlinked, total), (178, 3081, 67165, 79058))

    def test_negative_controls_rejected(self):
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr13drop_in_place17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN15hl_i3929_tr_lib12exercise_all17h0000000000000000E"))
        self.assertIsNotNone(self.mod.classify_symbol("_ZN5tokio7runtime4task3raw8shutdown17h8d348636b58bfd79E"))
        self.assertTrue(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"))
        self.assertTrue(self.mod.is_first_party_location("l1/src/exchange.rs:42"))
        self.assertFalse(self.mod.is_first_party_location("z_vendor/tokio/src/runtime/task/state.rs:502"))

        # Unmasked byte flip must fail byte_progress.compare
        r = next(x for x in self.doc["records"] if x["locations"])
        s, e = r["start"], r["end"]
        body = self.bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
        t_va, t_off = self.text["address"], self.text["offset"]
        tgt = self.target[t_off + (s - t_va):t_off + (e - t_va)]
        masked = set()
        for rel in r["relocations"]:
            off = rel["offset"]
            masked.update(range(max(0, off - 4), min(len(body), off + 12)))
        flip_i = next(i for i in range(len(body)) if i not in masked)
        bad = bytearray(body)
        bad[flip_i] ^= 0xFF
        self.assertFalse(byte_progress.compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"])
        self.assertNotEqual(self.fde_by_start.get(s), e - 1)

        # Poisoned first-party Location must be rejected
        poisoned = dict(self.loc_by_va)
        for rel in r["relocations"]:
            if rel.get("kind", rel.get("type")) == 2:
                disp = struct.unpack_from("<i", self.target, t_off + (s - t_va) + rel["offset"])[0]
                tva = s + rel["offset"] + disp - rel["addend"]
                if tva in poisoned:
                    poisoned[tva] = "/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"
                    break
        self.assertIsNone(self.mod.check_location_proof(self.target, self.text, poisoned, s, r["relocations"]))


if __name__ == "__main__":
    unittest.main()
