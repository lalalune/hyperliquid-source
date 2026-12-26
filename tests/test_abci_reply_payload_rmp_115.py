"""Static ABCI #3923 controls. No Cargo or captured ELF execution during discovery."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-reply-payload-rmp"
SPEC = importlib.util.spec_from_file_location("reply_payload_proof", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class ReplyPayload115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.primary = (PACKET / "bodies.bin").read_bytes()
        cls.context = (PACKET / "context.bin").read_bytes()
        cls.controls = (PACKET / "controls.bin").read_bytes()
        cls.built = proof.stored(cls.doc, cls.primary, cls.context)
        cls.node = proof.load_node()
        cls.native = {va: proof.body(cls.node, va) for va in proof.SITES}
        cls.code = {va: proof.decode(va, data) for va, data in cls.native.items()}
        cls.fields = {va: proof.operands(va, code) for va, code in cls.code.items()}

    @classmethod
    def tearDownClass(cls):
        del cls.node, cls.code

    def test_complete_windows(self):
        raw, aux, doc, shard = proof.evidence(self.node, self.built, self.controls,
                                              deepcopy(self.doc["controls"]))
        self.assertEqual((raw, aux, doc), (self.primary, self.context, self.doc))
        self.assertEqual(proof.encoded(doc), (PACKET / "records.json").read_bytes())
        self.assertEqual(shard, proof.compiler_shard(proof.SHARD, PACKET.name))
        rows = doc["records"]
        self.assertEqual([r["start"] for r in rows], [0x4D8EAD0, 0x4D8FCD0])
        self.assertEqual([r["instructions"] for r in rows], [1022, 618])
        self.assertEqual([r["comparison"]["raw_equal_bytes"] for r in rows], [4306, 2440])
        self.assertEqual([r["comparison"]["equal_non_relocation_bytes"] for r in rows], [4232, 2366])
        self.assertEqual([len(r["relocations"]) for r in rows], [92, 106])
        self.assertEqual([len(r["arms"]) for r in rows], [15, 15])
        unmatched = {int(k, 16) for k, r in doc["context"].items()
                     if not r["comparison"] or not r["comparison"]["relocation_qualified"]}
        self.assertEqual(unmatched, {0x57CE100, 0x57CEBA0, 0x57CF5D0, 0x57CF860})

    def test_unmatched_primitives_against_separate_linked_build(self):
        # Independent evidence for the four destinations, with no new credit.
        prior = PACKET.parent / "RE-002-node115-rmp-encode-link"
        doc = json.loads((prior / "linked-comparison.json").read_bytes())
        blob = (prior / "linked-code.bin").read_bytes()
        self.assertEqual(doc["target_sha256"], proof.SHA)
        for va, symbol in ((0x57CE100, "13write_map_len"), (0x57CEBA0, "15write_array_len"),
                           (0x57CF5D0, "3str9write_str"), (0x57CF860, "3str9write_str")):
            record, = [r for r in doc["records"] if r["id"].endswith(f"-{va:x}")]
            self.assertTrue(record["symbol"].startswith("_ZN3rmp6encode" + symbol + "17h"))
            offset = record["offset"]
            code = blob[offset:offset+record["length"]]
            self.assertEqual(proof.digest(code), record["sha256"])
            self.assertEqual(code, proof.body(self.node, va))

    def test_each_field_rejects_wrong_metadata_and_destination(self):
        for va, native in self.native.items():
            src, obj = self.built[va]
            fields = self.fields[va]
            for r in obj["relocations"]:
                at = r["offset"]
                for key in ("offset", "width", "kind", "addend", "symbol"):
                    old = r[key]
                    r[key] = "unrelated" if key == "symbol" else old + 1
                    try:
                        with self.assertRaises(ValueError):
                            proof.check_fields(va, src, obj, native, fields, self.built)
                    finally:
                        r[key] = old
                bad = bytearray(native)
                bad[at] ^= 1
                self.assertTrue(proof.compare(src, bad, obj["relocations"])["relocation_qualified"])
                kind, _ = fields[at]
                dest = va + at + 4 + struct.unpack_from("<i", bad, at)[0]
                with self.assertRaises(ValueError):
                    proof.check_fields(va, src, obj, bad, {**fields, at: (kind, dest)}, self.built)

    def test_non_relocation_bytes_and_truncation(self):
        for va, native in self.native.items():
            src, obj = self.built[va]
            with self.assertRaisesRegex(ValueError, "writer extent"):
                proof.check_fields(va, src[:-1], obj, native, self.fields[va], self.built)
            masked = {i for off in self.fields[va] for i in range(off, off+4)}
            # Exercise a distinct opcode byte in every decoded instruction.
            bad = bytearray(src)
            for pc in self.code[va]:
                n = pc - va
                self.assertNotIn(n, masked)
                bad[n] ^= 1
                self.assertFalse(proof.compare(bad, native, obj["relocations"])["relocation_qualified"])
                bad[n] ^= 1

    def test_swap_valid_address_writers(self):
        # Both address wrappers have identical text before relocation. Destination identity matters.
        for va, a, b in ((proof.OWNED, 0x4E0F970, 0x4E0FA80),
                         (proof.FALLIBLE, 0x4E0DC50, 0x4E0EF70)):
            self.assertEqual(self.built[a][0], self.built[b][0])
            src, obj = self.built[va]
            bad = bytearray(self.native[va])
            for pos, (k, dest) in self.fields[va].items():
                if k == 4 and dest in (a, b):
                    struct.pack_into("<i", bad, pos, a+b-dest-va-pos-4)
            fields = proof.operands(va, proof.decode(va, bad))
            self.assertTrue(proof.compare(src, bad, obj["relocations"])["relocation_qualified"])
            with self.assertRaisesRegex(ValueError, "callee symbol"):
                proof.check_fields(va, src, obj, bad, fields, self.built)

    def test_all_table_entries_and_permutation(self):
        for va, (_, address, *_) in proof.SITES.items():
            raw = proof.read(self.node, ".rodata", address, 60)
            table = self.built[va][1]["table"]
            for index in range(15):
                altered = bytearray(raw)
                altered[4*index] ^= 1
                with self.assertRaisesRegex(ValueError, "table arm"):
                    proof.check_table(va, table, altered)
                broken = deepcopy(table)
                broken[index]["addend"] += 1
                with self.assertRaisesRegex(ValueError, "table arm"):
                    proof.check_table(va, broken, raw)
            entries = proof.check_table(va, table, raw)
            # Token and spot have the same underlying field writer but distinct labels.
            entries[8], entries[9] = entries[9], entries[8]
            with self.assertRaises(ValueError):
                proof.inspect(self.node, va, self.code[va], entries)

    def test_unwind_and_caller_identity(self):
        for va, (_, _, parent, *_) in proof.SITES.items():
            raw, obj = self.built[va]
            for key, change in [("range", len(raw)-1), ("cie", ""), ("cfa", ""), ("lsda", "00")]:
                altered = deepcopy(obj)
                altered["frame"][key] = change
                with self.assertRaisesRegex(ValueError, "CIE or CFA"):
                    proof.check_writer(self.node, va, {**self.built, va: (raw, altered)})
            parent_code, parent_obj = self.built[parent]
            altered = dict(parent_obj, inner_call_field=0)
            with self.assertRaisesRegex(ValueError, "compiler caller"):
                proof.caller(self.node, va, {**self.built, parent: (parent_code, altered)})

    def test_archives_and_source_controls(self):
        with self.assertRaises(ValueError):
            proof.stored(self.doc, self.primary[:-1], self.context)
        with self.assertRaises(ValueError):
            proof.stored(self.doc, self.primary, self.context+b"x")
        with self.assertRaises(ValueError):
            proof.check_controls(self.node, self.controls[:-1], deepcopy(self.doc["controls"]))
        for key, sizes in (("same_address_type", [4569, 2773]), ("single_bool_key", [4588, 2778])):
            self.assertEqual([c["size"] for c in self.doc["controls"][key]], sizes)
        for row in self.doc["controls"]["wrong_key"]:
            self.assertTrue(row["comparison"]["relocation_qualified"])
            self.assertEqual(row["rejected_for"], "15 wrong key references")
        for row in self.doc["controls"]["swap_variants"]:
            self.assertFalse(row["comparison"]["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
