import copy
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_signing_digest_115 as T  # noqa: E402

USD_SEND_WRAPPER = 0x44338B0


class SigningDigestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = T.load_image()
        cls.rig = T.Rig(cls.image)
        cls.labels = T.label_table(cls.image)
        cls.triples = T.find_triples(cls.image)
        cls.row = next(r for r in cls.triples if r["wrapper"] == USD_SEND_WRAPPER)
        cls.spec = T.probe(cls.rig, cls.row)

    def test_keccak_vectors(self):
        self.assertEqual(T.keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(T.keccak256(b"abc").hex(), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        self.assertEqual(T.keccak256(b"a" * 136).hex(), T.keccak256(b"a" * 136).hex())
        self.assertNotEqual(T.keccak256(b"a" * 135), T.keccak256(b"a" * 136))

    def test_wrong_digest_refused(self):
        with self.assertRaises(T.EvidenceError):
            T.load_image(T.BINARY, "0" * 64)

    def test_labels(self):
        self.assertEqual(self.labels, [b"Local", b"Sandbox", b"Testnet", b"Mainnet"])

    def test_triples(self):
        self.assertEqual(len(self.triples), 40)
        self.assertEqual(len({r["wrapper"] for r in self.triples}), 40)
        self.assertEqual(self.row["hash"], 0x43D2B20)
        self.assertEqual(self.row["builder"], 0x43D3130)

    def test_usdsend_layout(self):
        spec = self.spec
        self.assertEqual(spec["status"], "ok")
        self.assertEqual(spec["name"], "UsdSend")
        self.assertEqual(spec["cid_off"], 48)
        got = [(f, k, o) for f, _, o, _, k in spec["layout"]]
        self.assertEqual(got, [("hyperliquidChain", "chain", 88), ("destination", "string", 0),
                               ("amount", "string", 24), ("time", "plain", 80)])
        self.assertEqual(spec["enums"]["hyperliquidChain"], self.labels)

    def test_usdsend_reference_matches_bytes(self):
        rng = T.Lcg(11)
        for index in range(12):
            case = T.make_case(self.spec, rng, self.labels, index)
            ok, out, steps = T.case_matches(self.rig, self.spec, self.labels, case)
            self.assertTrue(ok)
            self.assertGreater(steps, 1000)

    def test_real_sponge_equals_model(self):
        case = T.make_case(self.spec, T.Lcg(5), self.labels, 1)
        fast = T.case_matches(self.rig, self.spec, self.labels, case)
        self.rig.set_mode(False)
        try:
            real = T.case_matches(self.rig, self.spec, self.labels, case)
        finally:
            self.rig.set_mode(True)
        self.assertTrue(fast[0] and real[0])
        self.assertEqual(fast[1], real[1])
        self.assertGreater(real[2], 3 * fast[2])

    def test_reference_mutants_detected(self):
        case = T.make_case(self.spec, T.Lcg(3), self.labels, 2)
        for mutant in ("domain-name", "domain-version", "chain-id-plus-one", "prefix-0x1900", "drop-last-field",
                       "swap-first-two", "uint-little-endian", "type-string-no-prefix", "struct-hash-only"):
            ok, _, _ = T.case_matches(self.rig, self.spec, self.labels, case, mutant)
            self.assertFalse(ok, mutant)

    def test_wrong_inputs_detected(self):
        case = T.make_case(self.spec, T.Lcg(4), self.labels, 3)
        record, strings, values, chain_id, chain_idx = case
        # a different chain id in the record changes the digest
        other = bytearray(record)
        other[self.spec["cid_off"]] ^= 1
        out, _, _ = self.rig.call(USD_SEND_WRAPPER, bytes(other), strings)
        expect = T.reference_digest(self.spec["encode"], self.spec["fields"], values, chain_id)
        self.assertNotEqual(out[1:33], expect)
        # a selector outside the label table is not signed
        bad = bytearray(record)
        bad[88] = 40
        try:
            out, _, _ = self.rig.call(USD_SEND_WRAPPER, bytes(bad), strings)
            rejected = out[0] != 0
        except (T.Halt, T.EvidenceError, IndexError):
            rejected = True
        self.assertTrue(rejected)

    def test_entry_outside_function_halts(self):
        case = T.make_case(self.spec, T.Lcg(6), self.labels, 0)
        for entry in (USD_SEND_WRAPPER + 0x10, 0x10):
            with self.assertRaises((T.Halt, T.EvidenceError, T.Panicked, IndexError)):
                self.rig.call(entry, case[0], case[1])
        self.rig.reset()

    def test_corrupted_code_byte_detected(self):
        image = copy.copy(self.image)
        blob = bytearray(self.image.blob)
        image.blob = blob
        rig = T.Rig(image)
        rig.real_extra = set(self.rig.real_extra)
        rig.set_mode(True)
        case = T.make_case(self.spec, T.Lcg(8), self.labels, 4)
        self.assertTrue(T.case_matches(rig, self.spec, self.labels, case)[0])
        base, text = self.image.text_bytes()
        body = text[0x43D2B20 - base:0x43D2B20 - base + 0x200]
        at = body.find(b"\x41\x0f\xb6\x47\x58")
        self.assertGreater(at, 0)
        blob[self.image.offset(0x43D2B20 + at + 4)] += 1
        rig.m.cache.clear()
        try:
            ok = T.case_matches(rig, self.spec, self.labels, case)[0]
        except (T.Halt, T.EvidenceError, T.Panicked, IndexError):
            ok = False
        self.assertFalse(ok)

    def test_case_generation_is_deterministic(self):
        first = T.make_case(self.spec, T.Lcg(9), self.labels, 5)
        second = T.make_case(self.spec, T.Lcg(9), self.labels, 5)
        self.assertEqual(first, second)
        self.assertNotEqual(first, T.make_case(self.spec, T.Lcg(10), self.labels, 5))

    def test_byte_edit_table(self):
        edits = T.byte_edits(self.image, self.spec)
        labels = [e[0] for e in edits]
        for want in ("domain-name-alloc-size", "domain-version-byte", "selector-read-offset", "time-read-offset",
                     "sponge-rate-immediate", "prefix-literal-byte0", "domain-name-literal-byte"):
            self.assertIn(want, labels)
        self.assertEqual(len(labels), len(set(labels)))
        self.assertTrue(all(mode in ("fast", "real") for *_, mode in edits))

    def test_wrong_layout_is_found(self):
        shifted = dict(self.spec, cid_off=self.spec["cid_off"] + 8)
        self.assertTrue(T.wrong_spec_found(self.rig, shifted, self.spec, self.labels))
        self.assertFalse(T.wrong_spec_found(self.rig, self.spec, self.spec, self.labels))

    def test_selector_labels_come_from_the_wrapper(self):
        self.assertEqual(T.enum_labels(self.rig, USD_SEND_WRAPPER, 88), self.labels)
        self.assertEqual(T.enum_labels(self.rig, USD_SEND_WRAPPER, 89), [])

    def test_parse_encode_type(self):
        self.assertEqual(T.parse_encode_type(b"HyperliquidTransaction:A(string x,uint64 y)"), ("A", [("x", "string"), ("y", "uint64")]))
        self.assertIsNone(T.parse_encode_type(b"Other:A(string x)"))
        self.assertIsNone(T.parse_encode_type(b"HyperliquidTransaction:A"))


class OtherFamiliesTests(unittest.TestCase):
    """Wrappers with selectors, bytes32 ids, ten fields and multi-sig addresses resolve and reproduce their digests."""

    @classmethod
    def setUpClass(cls):
        cls.image = T.load_image()
        cls.rig = T.Rig(cls.image)
        cls.labels = T.label_table(cls.image)
        cls.by_wrapper = {r["wrapper"]: r for r in T.find_triples(cls.image)}

    def check(self, wrapper, name, fields, kinds):
        spec = T.probe(self.rig, self.by_wrapper[wrapper])
        self.assertEqual(spec["status"], "ok")
        self.assertEqual(spec["name"], name)
        self.assertEqual(len(spec["layout"]), fields)
        self.assertEqual(sorted(set(k for *_, k in spec["layout"])), kinds)
        rng = T.Lcg(wrapper)
        for index in range(6):
            case = T.make_case(spec, rng, self.labels, index)
            self.assertTrue(T.case_matches(self.rig, spec, self.labels, case)[0])
        return spec

    def test_gov_vote_selector_and_bytes32(self):
        spec = self.check(0x4431640, "GovVote", 4, ["chain", "enum", "plain"])
        self.assertEqual(len(spec["enums"]["choice"]), 3)

    def test_send_asset_eight_and_ten_fields(self):
        self.check(0x44331C0, "SendAsset", 8, ["chain", "plain", "string"])
        self.check(0x4430F50, "SendAsset", 10, ["chain", "plain", "string"])

    def test_multi_sig_family_has_signer_addresses(self):
        spec = self.check(0x442F740, "CWithdraw", 5, ["chain", "plain"])
        self.assertEqual([f for f, *_ in spec["layout"]][:3], ["hyperliquidChain", "payloadMultiSigUser", "outerSigner"])

    def test_dyn_callback_actions_stay_unresolved(self):
        with self.assertRaises(T.Halt):
            self.rig.learn(0x4433F90)

    def test_libc_slots_are_named(self):
        names = set(T.glob_dat_names(self.image).values())
        self.assertIn("memcpy", names)
        self.assertIn("memmove", names)

    def test_synthetic_usdsend_vector(self):
        """A hand-built UsdSend record: Testnet, a fixed destination, amount 1.25, time 1700000000, chain id 1337."""
        spec = T.probe(self.rig, self.by_wrapper[0x44338B0])
        offsets = dict((f, o) for f, _, o, _, _ in spec["layout"])
        record = bytearray(0x200)
        record[spec["cid_off"]:spec["cid_off"] + 32] = (1337).to_bytes(32, "little")
        record[offsets["hyperliquidChain"]] = 2
        destination, amount = b"0x00000000000000000000000000000000000000a1", b"1.25"
        record[offsets["destination"]:offsets["destination"] + 24] = (42).to_bytes(8, "little") + T.STR_AREA.to_bytes(8, "little") + (42).to_bytes(8, "little")
        record[offsets["amount"]:offsets["amount"] + 24] = (4).to_bytes(8, "little") + (T.STR_AREA + 64).to_bytes(8, "little") + (4).to_bytes(8, "little")
        record[offsets["time"]:offsets["time"] + 8] = (1700000000).to_bytes(8, "little")
        out, _, _ = self.rig.call(0x44338B0, bytes(record), [(T.STR_AREA, destination), (T.STR_AREA + 64, amount)])
        encode = b"HyperliquidTransaction:UsdSend(string hyperliquidChain,string destination,string amount,uint64 time)"
        words = [T.keccak256(b"Testnet"), T.keccak256(destination), T.keccak256(amount), T.be32(1700000000)]
        expect = T.keccak256(b"\x19\x01" + T.domain_separator(1337) + T.struct_hash(encode, words))
        self.assertEqual(out[0], 0)
        self.assertEqual(out[1:33], expect)
        self.assertEqual(spec["encode"], encode)

    def test_resolved_actions_sample(self):
        names = set()
        for wrapper in sorted(self.by_wrapper)[::4]:
            try:
                spec = T.probe(self.rig, self.by_wrapper[wrapper])
            except T.Halt:
                continue
            if spec["status"] != "ok":
                continue
            names.add(spec["name"])
            rng = T.Lcg(wrapper + 1)
            for index in range(2):
                case = T.make_case(spec, rng, self.labels, index)
                self.assertTrue(T.case_matches(self.rig, spec, self.labels, case)[0], hex(wrapper))
        self.assertGreaterEqual(len(names), 6)

    def test_category_and_abstraction_labels(self):
        category = T.probe(self.rig, self.by_wrapper[0x442F3D0])
        self.assertEqual(category["enums"]["category"], [b"accelerated", b"constitutional", b"ecosystem", b"electoral"])
        vote = T.probe(self.rig, self.by_wrapper[0x4431640])
        self.assertEqual(vote["enums"]["choice"], [b"yes", b"no", b"abstain"])
        self.assertEqual(category["enums"]["hyperliquidChain"], self.labels)

    def test_event_split_and_cover(self):
        events = [("r", 48, 16), ("r", 64, 8), ("m", "d", 0), ("r", 88, 1), ("m", "v", 0), ("r", 0, 8), ("r", 0, 8)]
        pre, groups = T.split_events(events)
        self.assertEqual(pre, [(48, 16), (64, 8)])
        self.assertEqual(groups, [[(88, 1)]])
        self.assertEqual(T.cover([(0, 8), (0, 8), (8, 4)]), ([(0, 8), (8, 4)], 0))
        self.assertEqual(T.cover([]), ([], None))



# ---- exact-record tests (appended) ----
import math as _math
import struct as _struct


def _synthetic_image():
    blob = bytearray(0x4000)
    blob[0x1000] = 0xC3
    blob[0x1010:0x1014] = b"\x48\x89\xd8\xc3"
    labels = [b"Local", b"Sandbox", b"Testnet", b"Mainnet"]
    slots = [T.SLOT_VALUE, T.SLOT_STRUCT, T.SLOT_UPDATE, T.SLOT_FINAL, T.SLOT_DOMAIN,
             T.SLOT_ALLOC, T.SLOT_FREE, T.SLOT_REALLOC, T.SLOT_REALLOC_AL, T.SLOT_ALLOC_AL,
             0x64E0158, 0x64ECB70]
    entries = [(slot, 8, 0x400100 + 16 * i, 0) for i, slot in enumerate(slots)]
    for i, lab in enumerate(labels):
        entries.append((T.LABEL_PTRS + 8 * i, 8, 0x458800 + 16 * i, 0))
        blob[0x3800 + 16 * i:0x3800 + 16 * i + len(lab)] = lab
        _struct.pack_into("<Q", blob, 0x3700 + 8 * i, len(lab))
    entries.append((0x64DF000, 6, 0, 1))
    for j, (slot, kind, add, sym) in enumerate(entries):
        _struct.pack_into("<QQq", blob, 0x2000 + 24 * j, slot, (sym << 32) | kind, add)
    _struct.pack_into("<I", blob, 0x2800 + 24, 0)
    blob[0x2900:0x2907] = b"memcpy\0"
    sections = [
        {"type": 1, "name": ".text", "address": 0x400000, "size": 0x100, "offset": 0x1000},
        {"type": 4, "name": ".rela.dyn", "address": 0x500000, "size": 24 * len(entries), "offset": 0x2000},
        {"type": 11, "name": ".dynsym", "address": 0x500100, "size": 48, "offset": 0x2800},
        {"type": 3, "name": ".dynstr", "address": 0x500200, "size": 16, "offset": 0x2900},
        {"type": 1, "name": ".rodata", "address": 0x458000, "size": 0x1000, "offset": 0x3000},
    ]
    img = object.__new__(T.Image)
    img.blob = blob
    img.relative_map = None
    img.sections = sections
    img.mapped = sorted((s for s in sections if s["type"] != 8 and s["address"] and s["size"]),
                        key=lambda s: s["address"])
    img.named = {s["name"]: s for s in sections}
    img.fde_ends = {0x400000: 0x400100}
    img.starts = [0x400000]
    return img


def _usd_spec(labels):
    return dict(name="UsdSend", status="ok",
                encode=b"HyperliquidTransaction:UsdSend(string hyperliquidChain,string destination,string amount,uint64 time)",
                fields=[("hyperliquidChain", "string"), ("destination", "string"),
                        ("amount", "string"), ("time", "uint64")],
                layout=[("hyperliquidChain", "string", 88, ((88, 1),), "chain"),
                        ("destination", "string", 0, ((0, 8), (8, 8), (16, 8)), "string"),
                        ("amount", "string", 24, ((24, 8), (32, 8), (40, 8)), "string"),
                        ("time", "uint64", 80, ((80, 8),), "plain")],
                cid_off=48, enums={"hyperliquidChain": list(labels)},
                wrapper=0x400000, hash=0x400000, builder=0x400000, slot=0x64E1000, steps=10)


class ExactRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = _synthetic_image()
        cls.rig = T.Rig(cls.image)
        cls.labels = [b"Local", b"Sandbox", b"Testnet", b"Mainnet"]
        cls.spec = _usd_spec(cls.labels)

    def test_reference_words_are_exact(self):
        for bad in (5, [97], "abc", bytearray(b"abc")):
            with self.assertRaises(T.EvidenceError):
                T.keccak256(bad)
        self.assertEqual(T.keccak256(b"abc").hex(),
                         "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        for bad in (True, -1, 1 << 256, 1.0):
            with self.assertRaises(T.EvidenceError):
                T.be32(bad)
        self.assertEqual(T.be32(1), bytes(31) + b"\x01")
        self.assertEqual(T.be32(0), bytes(32))
        for ftype, value in (("uint64", 1 << 64), ("uint64", True), ("uint32", 1 << 32),
                             ("bool", "x"), ("bool", 2), ("bool", None), ("bool", True),
                             ("address", b"\x01" * 19), ("address", bytearray(20)),
                             ("bytes32", b"\x01" * 31), ("string", [97])):
            with self.assertRaises(T.EvidenceError):
                T.field_word(ftype, value)
        with self.assertRaises(T.EvidenceError):
            T.field_word(b"uint64", 1)
        with self.assertRaises(ValueError):
            T.field_word("uint8", 1)
        self.assertEqual(T.field_word("uint64", 1700000000), T.be32(1700000000))
        self.assertEqual(T.field_word("bool", 1), T.be32(1))
        self.assertEqual(T.field_word("bool", 0), T.be32(0))
        self.assertEqual(T.field_word("address", b"\x02" * 20), bytes(12) + b"\x02" * 20)
        self.assertEqual(T.field_word("bytes32", b"\x03" * 32), b"\x03" * 32)
        self.assertEqual(T.field_word("string", b"Testnet"), T.keccak256(b"Testnet"))
        for bad_words in ([b"\x01" * 16], [bytearray(32)], "x"):
            with self.assertRaises(T.EvidenceError):
                T.struct_hash(b"E", bad_words)
        self.assertEqual(T.struct_hash(b"E", [bytes(32)]), T.keccak256(T.keccak256(b"E") + bytes(32)))
        for bad_chain in (True, -1, 1 << 256):
            with self.assertRaises(T.EvidenceError):
                T.domain_separator(bad_chain)
        with self.assertRaises(T.EvidenceError):
            T.domain_separator(1337, name=bytearray(T.DOMAIN_NAME))
        manual = T.keccak256(T.keccak256(T.DOMAIN_TYPE) + T.keccak256(T.DOMAIN_NAME)
                              + T.keccak256(T.DOMAIN_VERSION) + T.be32(1337) + bytes(32))
        self.assertEqual(T.domain_separator(1337), manual)

    def test_digest_and_parse_records_are_exact(self):
        enc, fields = self.spec["encode"], self.spec["fields"]
        values = [b"Testnet", b"0xabc", b"1.25", 1700000000]
        for bad_values in (values[:2], values + [1]):
            with self.assertRaises(T.EvidenceError):
                T.reference_digest(enc, fields, bad_values, 1337)
        for bad_mutant in ("bogus", True, 1):
            with self.assertRaises(T.EvidenceError):
                T.reference_digest(enc, fields, values, 1337, bad_mutant)
        with self.assertRaises(T.EvidenceError):
            T.reference_digest(enc, [list(f) for f in fields], values, 1337)
        with self.assertRaises(T.EvidenceError):
            T.reference_digest(bytearray(enc), fields, values, 1337)
        with self.assertRaises(T.EvidenceError):
            T.reference_digest(enc, fields, values, True)
        words = [T.keccak256(b"Testnet"), T.keccak256(b"0xabc"), T.keccak256(b"1.25"), T.be32(1700000000)]
        expect = T.keccak256(b"\x19\x01" + T.domain_separator(1337) + T.struct_hash(enc, words))
        self.assertEqual(T.reference_digest(enc, fields, values, 1337), expect)
        self.assertNotEqual(T.reference_digest(enc, fields, values, 1337, "chain-id-plus-one"), expect)
        with self.assertRaises(T.EvidenceError):
            T.parse_encode_type("HyperliquidTransaction:A(string x)")
        with self.assertRaises(T.EvidenceError):
            T.parse_encode_type(bytearray(b"HyperliquidTransaction:A(string x)"))
        self.assertIsNone(T.parse_encode_type(b"HyperliquidTransaction:A(x)"))
        self.assertIsNone(T.parse_encode_type(b"HyperliquidTransaction:A()"))
        self.assertEqual(T.parse_encode_type(b"HyperliquidTransaction:A(string x,uint64 y)"),
                         ("A", [("x", "string"), ("y", "uint64")]))
        self.assertIsNone(T.parse_encode_type(b"Other:A(string x)"))
        self.assertIsNone(T.parse_encode_type(b"HyperliquidTransaction:A"))

    def test_case_records_are_exact(self):
        for bad_seed in (True, 1.5, -1, "9"):
            with self.assertRaises(T.EvidenceError):
                T.Lcg(bad_seed)
        rng = T.Lcg(9)
        for bad_n in (0, True, 1.5):
            with self.assertRaises(T.EvidenceError):
                rng.below(bad_n)
        with self.assertRaises(T.EvidenceError):
            rng.bytes(True)
        self.assertEqual(T.Lcg(9).next(), T.Lcg(9).next())
        self.assertEqual(len(T.Lcg(9).bytes(4)), 4)
        spec = self.spec
        with self.assertRaises(T.EvidenceError):
            T.make_case(dict(spec, cid_off=True), T.Lcg(9), self.labels, 5)
        with self.assertRaises(T.EvidenceError):
            T.make_case(spec, T.Lcg(9), self.labels, True)
        shifted = dict(spec, layout=[(f, ty, -1 if k == "chain" else o, r, k) for f, ty, o, r, k in spec["layout"]])
        with self.assertRaises(T.EvidenceError):
            T.make_case(shifted, T.Lcg(9), self.labels, 5)
        floated = dict(spec, layout=[(f, ty, 1.5 if k == "chain" else o, r, k) for f, ty, o, r, k in spec["layout"]])
        with self.assertRaises(T.EvidenceError):
            T.make_case(floated, T.Lcg(9), self.labels, 5)
        with self.assertRaises(T.EvidenceError):
            T.make_case(dict(spec, enums={"hyperliquidChain": []}), T.Lcg(9), self.labels, 5)
        with self.assertRaises(T.EvidenceError):
            T.make_case([], T.Lcg(9), self.labels, 5)
        first = T.make_case(spec, T.Lcg(9), self.labels, 5)
        self.assertEqual(first, T.make_case(spec, T.Lcg(9), self.labels, 5))
        self.assertEqual(len(first[0]), 0x200)
        self.assertEqual(len(first[2]), 4)
        for bad_events in ([("x", 1, 2)], [("r", 0)], [("r", 1.5, 8)], [("r", 0, True)]):
            with self.assertRaises(T.EvidenceError):
                T.split_events(bad_events)
        events = [("r", 48, 16), ("r", 64, 8), ("m", "d", 0), ("r", 88, 1), ("m", "v", 0), ("r", 0, 8), ("r", 0, 8)]
        pre, groups = T.split_events(events)
        self.assertEqual(pre, [(48, 16), (64, 8)])
        self.assertEqual(groups, [[(88, 1)]])
        for bad_reads in ([[0, 8]], [(0, 8.0)], [(0, True)]):
            with self.assertRaises(T.EvidenceError):
                T.cover(bad_reads)
        self.assertEqual(T.cover([(0, 8), (0, 8), (8, 4)]), ([(0, 8), (8, 4)], 0))
        self.assertEqual(T.cover([]), ([], None))

    def test_machine_records_are_exact(self):
        mem = T.Memory(self.image)
        mem.write(T.HEAP_BASE, 1, 0xAA)
        for args in ((T.HEAP_BASE, 1, -1), (T.HEAP_BASE, 1, 256), (T.HEAP_BASE, 1, True),
                     (T.HEAP_BASE, 3, 7), (float(T.HEAP_BASE), 1, 5)):
            with self.assertRaises(T.EvidenceError):
                mem.write(*args)
        self.assertEqual(mem.bytes_at(T.HEAP_BASE, 1), b"\xaa")
        for bad_count in (True, 3, 0, -1):
            with self.assertRaises(T.EvidenceError):
                mem.read(T.HEAP_BASE, bad_count)
        for bad_data in ([7, 8], "ab", bytearray(b"ab")):
            with self.assertRaises(T.EvidenceError):
                mem.put_bytes(T.HEAP_BASE, bad_data)
        for bad_used in (True, -1, 1.5):
            with self.assertRaises(T.EvidenceError):
                mem.reset(bad_used)
        mem.statics[0x500000] = True
        with self.assertRaises(T.EvidenceError):
            mem.bytes_at(0x500000, 8)
        mem.write(T.HEAP_BASE, 8, 0x1122334455667788)
        self.assertEqual(mem.read(T.HEAP_BASE, 8), 0x1122334455667788)
        mem.statics[0x500000] = 0x1122334455667788
        self.assertEqual(mem.bytes_at(0x500000, 4), b"\x88\x77\x66\x55")
        m = T.Machine(self.image)
        m.regs[T.RSP] = T.STACK_TOP - 0x100
        for operand in (("r", True), ["r", 1], ("bogus", 1), ("i", 5), ("r", 16)):
            with self.assertRaises(T.EvidenceError):
                m.put(operand, 8, 7)
        for bad_width in (3, True, 16, 0):
            with self.assertRaises(T.EvidenceError):
                m.get(("r", 1), bad_width)
        with self.assertRaises(T.EvidenceError):
            m.put(("r", 2), 8, True)
        for operand in (("m", 1, None, 3, 0, False), ("m", True, None, 1, 0, False), ("m", 1, None, 1, 1.5, False)):
            with self.assertRaises(T.EvidenceError):
                m.address(operand)
        for bad_code in (16, True, 4.0, -1):
            with self.assertRaises(T.EvidenceError):
                m.condition(bad_code)
        with self.assertRaises(T.EvidenceError):
            m.set_logic(1.5, 8)
        with self.assertRaises(T.EvidenceError):
            m.set_logic(True, 8)
        with self.assertRaises(T.EvidenceError):
            m.set_logic(-(1 << 65), 8)
        with self.assertRaises(T.EvidenceError):
            m.set_logic(0, 3)
        m.set_logic(-1, 8)
        self.assertEqual((m.zf, m.sf), (False, True))
        with self.assertRaises(T.EvidenceError):
            m.add_sub(1, 2, "x", 8, False)
        with self.assertRaises(T.EvidenceError):
            m.add_sub(1, 2, 0, 8, "x")
        with self.assertRaises(T.EvidenceError):
            m.push(True)
        for bad_args in ({True: 5}, {16: 5}, {0: 1.5}, {0: -1}):
            with self.assertRaises(T.EvidenceError):
                T.Machine(self.image).run(0x400000, bad_args)
        with self.assertRaises(T.EvidenceError):
            T.Machine(self.image).run(float(0x400000), {})
        with self.assertRaises(T.EvidenceError):
            T.Machine(self.image, {0x400000: 256})
        with self.assertRaises(T.EvidenceError):
            T.Machine(object())
        with self.assertRaises(T.EvidenceError):
            T.Insn(0x400000, 1, "mov", ("r", 0), ("i", 5), width=3)
        with self.assertRaises(T.EvidenceError):
            T.Insn(1.5, 1, "ret")
        with self.assertRaises(T.EvidenceError):
            T.decode(m.read_code, float(0x400000))
        with self.assertRaises(T.EvidenceError):
            T.decode(lambda va, n: b"\x48", 0x400000)
        with self.assertRaises(T.EvidenceError):
            T.decode(lambda va, n: [0xC3] + [0] * 15, 0x400000)
        with self.assertRaises(T.EvidenceError):
            T.sse_arith("bogus", T.to_bits(6.0), T.to_bits(3.0))
        with self.assertRaises(T.EvidenceError):
            T.to_float(True)
        for bad_value in (True, 2, "1.0"):
            with self.assertRaises(T.EvidenceError):
                T.to_bits(bad_value)
        with self.assertRaises(T.EvidenceError):
            T.fdiv(True, 2.0)
        with self.assertRaises(T.EvidenceError):
            T.fdiv(1, 2)
        m.put(("r", 3), 8, 0x1234)
        self.assertEqual(m.get(("r", 3), 8), 0x1234)
        m.put(("r", 3), 8, -1)
        self.assertEqual(m.regs[3], (1 << 64) - 1)
        self.assertTrue(_math.isnan(T.to_float(-1)))
        self.assertTrue(_math.isnan(T.to_float((1 << 64) - 1)))
        self.assertFalse(m.condition(4))
        self.assertEqual(T.Machine(self.image).run(0x400000, {}), T.POISON)
        self.assertEqual(T.decode(m.read_code, 0x400000).op, "ret")

    def test_rig_and_image_records_are_exact(self):
        rig, spec = self.rig, self.spec
        for bad_record in ([1, 2, 3], bytearray(0x200), bytes(0x300), "x"):
            with self.assertRaises(T.EvidenceError):
                rig.call(0x400000, bad_record)
        for bad_strings in ([(T.STR_AREA, "abc")], [(T.STR_AREA, [97])], {T.STR_AREA: b"a"}):
            with self.assertRaises(T.EvidenceError):
                rig.call(0x400000, bytes(0x200), bad_strings)
        with self.assertRaises(T.EvidenceError):
            rig.call(float(0x400000), bytes(0x200))
        with self.assertRaises(T.EvidenceError):
            rig.call(0x400000, bytes(0x200), (), log="x")
        out, _, steps = rig.call(0x400000, bytes(0x200), [(T.STR_AREA, b"a")])
        self.assertEqual(out, bytes(33))
        self.assertGreaterEqual(steps, 1)
        with self.assertRaises(T.EvidenceError):
            rig.take(8, 3)
        with self.assertRaises(T.EvidenceError):
            rig.take(-1, 16)
        with self.assertRaises(T.EvidenceError):
            rig.set_mode("x")
        with self.assertRaises(T.EvidenceError):
            rig.learn(0x400000, limit=True)
        for bad_offset in (-1, 0x200, True, 1.5):
            with self.assertRaises(T.EvidenceError):
                T.enum_labels(rig, 0x400000, bad_offset)
        self.assertEqual(T.enum_labels(rig, 0x400000, 88), [])
        for bad_count in (True, 2.0, -1):
            with self.assertRaises(T.EvidenceError):
                T.label_table(self.image, bad_count)
        self.assertEqual(T.label_table(self.image), self.labels)
        self.assertEqual(T.label_table(self.image, 2), self.labels[:2])
        with self.assertRaises(T.EvidenceError):
            T.probe(rig, {})
        with self.assertRaises(T.EvidenceError):
            T.probe(object(), {"wrapper": 0x400000, "hash": 1, "builder": 2, "slot": 3})
        case = T.make_case(spec, T.Lcg(4), self.labels, 3)
        with self.assertRaises(T.EvidenceError):
            T.case_matches(rig, spec, self.labels, (bytes(0x200), []))
        with self.assertRaises(T.EvidenceError):
            T.case_matches(rig, spec, self.labels, (case[0], case[1], case[2][:2], case[3], case[4]))
        with self.assertRaises(T.EvidenceError):
            T.case_matches(rig, spec, self.labels, case, "bogus")
        with self.assertRaises(T.EvidenceError):
            T.case_matches(rig, spec, self.labels, case, entry=True)
        ok, out, _ = T.case_matches(rig, spec, self.labels, case)
        self.assertFalse(ok)
        self.assertEqual(len(out), 33)
        with self.assertRaises(T.EvidenceError):
            T.copy_image(object())
        self.assertEqual(T.copy_image(self.image).blob, self.image.blob)
        with self.assertRaises(T.EvidenceError):
            self.image.offset(True)
        with self.assertRaises(T.EvidenceError):
            self.image.offset(4096.5)
        with self.assertRaises(T.EvidenceError):
            self.image.fde(True)
        self.assertEqual(self.image.offset(0x400000), 0x1000)
        self.assertEqual(self.image.fde(0x400000), (0x400000, 0x400100))
        self.assertEqual(T.glob_dat_names(self.image), {0x64DF000: "memcpy"})
        dup = _synthetic_image()
        dup.sections = dup.sections + [dict(dup.sections[0])]
        dup.mapped = sorted((s for s in dup.sections if s["type"] != 8 and s["address"] and s["size"]),
                            key=lambda s: s["address"])
        dup.named = {s["name"]: s for s in dup.sections}
        with self.assertRaises(T.EvidenceError):
            T.glob_dat_names(dup)
        overrun = _synthetic_image()
        overrun.sections[0] = dict(overrun.sections[0], size=len(overrun.blob))
        overrun.mapped = sorted((s for s in overrun.sections if s["type"] != 8 and s["address"] and s["size"]),
                                key=lambda s: s["address"])
        overrun.named = {s["name"]: s for s in overrun.sections}
        with self.assertRaises(T.EvidenceError):
            T.glob_dat_names(overrun)
        nobits = _synthetic_image()
        nobits.sections = nobits.sections + [{"type": 8, "name": ".bss", "address": 0x600000, "size": 0x10000, "offset": 0x4000}]
        nobits.named = {s["name"]: s for s in nobits.sections}
        self.assertEqual(T.glob_dat_names(nobits), {0x64DF000: "memcpy"})
        past_str = _synthetic_image()
        _struct.pack_into("<I", past_str.blob, 0x2800 + 24, 15)
        past_str.blob[0x290F] = 0x41
        with self.assertRaises(T.EvidenceError):
            T.glob_dat_names(past_str)
        with self.assertRaises(T.EvidenceError):
            T.detect_mutants(rig, self.labels, [], self.image)
        with self.assertRaises(T.EvidenceError):
            T.byte_edits(self.image, {})
        with self.assertRaises(T.EvidenceError):
            T.wrong_spec_found(rig, dict(spec, cid_off=1.5), spec, self.labels)
        self.assertTrue(T.wrong_spec_found(rig, spec, spec, self.labels))

if __name__ == "__main__":
    unittest.main()
