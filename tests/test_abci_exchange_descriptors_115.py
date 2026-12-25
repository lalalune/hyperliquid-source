"""RE-009. Read back each Exchange descriptor and reject wrong type/drop bindings."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-exchange-descriptors"
LAUNCH = PACKET.parent / "RE-009-node115-abci-exchange-launch"
VISIT = ROOT / "research/data-windows/fp-abci-visit-descriptors.json"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import check_descriptors as checker
from byte_progress import compare_data, digest
from elf_index import sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
STARTS = {0x2b7f5b0: 0x644b2d0, 0x54423c0: 0x64a8160}
EXCLUDED = {0x644b2d0, 0x64a8160, 0x64a8390, 0x64a8480}


class ExchangeDescriptors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.tables = (PACKET / "tables.bin").read_bytes()
        cls.rows = cls.doc["records"]
        cls.by_va = {r["address"]: r for r in cls.rows}
        cls.published = checker.Published()
        cls.parents = json.loads((LAUNCH / "records.json").read_bytes())["records"]
        if digest(node) != SHA or cls.doc["target_sha256"] != SHA:
            raise ValueError("node #115")
        sec = {s["name"]: s for s in sections(node)}

        def read(section, address, size):
            s = sec[section]
            if not 0 <= address-s["address"] <= s["size"]-size:
                raise ValueError("outside " + section)
            offset = s["offset"] + address - s["address"]
            return node[offset:offset+size]

        cls.native = {a: read(".data.rel.ro", a, 40)
                      for b in STARTS.values() for a in range(b, b + 45*40, 40)}
        cls.leas = {p: read(".text", p, 7) for row in cls.rows
                    for site in row["sites"] for p in [int(site["instruction"], 16)]}
        targets = {va+k for va in cls.native for k in range(40)}
        dyn = sec[".rela.dyn"]
        cls.words = {pos: (kind, addend) for pos, kind, addend in struct.iter_unpack(
            "<QQq", read(".rela.dyn", dyn["address"], dyn["size"])) if pos in targets}

    def test_published_sources_and_all_records(self):
        for path, expected in self.doc["inputs"].items():
            self.assertEqual(digest((ROOT / path).read_bytes()), expected)
        self.assertEqual(len(self.tables), 3600)
        self.assertEqual(digest(self.tables), self.doc["tables_sha256"])
        self.assertEqual(len(self.rows), 90)
        windows = [w for w in json.loads(VISIT.read_bytes())["data_windows"]
                   if w["address"] in self.native]
        self.assertEqual(self.published.windows.keys(), self.native.keys())
        self.assertEqual(len(windows), 86)
        mapping = {w["address"]: w for w in windows}
        self.assertEqual(set(mapping), self.native.keys() - EXCLUDED)
        self.assertEqual({r["address"] for r in self.rows if r["excluded"]}, EXCLUDED)
        totals = Counter()
        layouts = set()
        for i, row in enumerate(self.rows):
            va = row["address"]
            self.assertEqual(va, STARTS[row["launcher"]] + (row["tag"]-1)*40)
            self.assertEqual(row["source_offset"], 40*i)
            body = self.tables[40*i:40*i+40]
            self.assertEqual(body, self.native[va])
            stats = compare_data(body, self.native[va], row["relocations"], self.words, va)
            self.assertEqual(stats, row["comparison"])
            layout = self.published.check(row, body)
            w = self.published.windows[va]
            source = w["source"]
            raw = self.published.sources[source["path"]]
            self.assertEqual(raw[source["offset"]:source["offset"]+source["length"]], body)
            self.assertEqual(source["body_sha256"], digest(body))
            self.assertEqual(w["target_body_sha256"], digest(self.native[va]))
            ref = w["relocations"]
            key, index, field = ref["pointer"]
            record = self.published.records[ref["path"]][key][index]
            self.assertEqual(int(str(record["address"]), 0), va)
            self.assertEqual(record[field], row["relocations"])
            if va in EXCLUDED:
                continue
            layouts.add(layout)
            self.assertEqual(w, mapping[va])
            self.assertEqual(record["layout"], layout)
            self.assertEqual(source["offset"], self.published.layouts[layout]["source_offset"])
            totals.update({k: stats[k] for k in ("raw_equal_bytes", "relocation_bytes",
                                                 "equal_non_relocation_bytes")})
        self.assertEqual(len(layouts), 26)
        self.assertEqual(totals, dict(raw_equal_bytes=3440, relocation_bytes=1824,
                                      equal_non_relocation_bytes=1616))

    def test_equal_bytes_cannot_rebind_receiver(self):
        pub = self.published
        for addr, other in [(0x644b500, 0x644b5f0), (0x64a8390, 0x64a8480)]:
            left, right = pub.windows[addr], pub.windows[other]
            self.assertEqual(self.native[addr], self.native[other])
            self.assertEqual(self.by_va[addr]["relocations"], self.by_va[other]["relocations"])
            self.assertNotEqual(self.by_va[addr]["ordinals"], self.by_va[other]["ordinals"])
            with patch.dict(left, relocations=right["relocations"]):
                with self.assertRaisesRegex(ValueError, "registry record binding"):
                    pub.check(self.by_va[addr], self.native[addr])
            with patch.dict(pub.candidates[addr], code_references=pub.candidates[other]["code_references"]):
                with self.assertRaisesRegex(ValueError, "reference sites"):
                    pub.check(self.by_va[addr], self.native[addr])

    def test_equal_model_bytes_can_hide_a_drop_word(self):
        pub = self.published
        aliases = Counter()
        for addr, row in self.by_va.items():
            layout = pub.candidates[addr]["layout"]
            twin = "d" + layout[1:]
            if not layout.startswith("n_") or twin not in pub.layouts:
                continue
            model, other = pub.layouts[layout], pub.layouts[twin]
            self.assertEqual(model["source_body_sha256"], other["source_body_sha256"])
            self.assertNotEqual(model["source_offset"], other["source_offset"])
            self.assertEqual(model["model_relocations"], other["model_relocations"][1:])
            self.assertEqual(other["model_relocations"][0]["offset"], 0)
            aliases[layout] += 1
            with patch.dict(model, model_relocations=other["model_relocations"]):
                with self.assertRaisesRegex(ValueError, "model relocations"):
                    pub.check(row, self.native[addr])
            if addr not in EXCLUDED:
                # These published offsets point to identical bytes, even for the method slots.
                with patch.dict(pub.windows[addr]["source"], offset=other["source_offset"]):
                    with self.assertRaisesRegex(ValueError, "registry source"):
                        pub.check(row, self.native[addr])
        self.assertEqual((len(aliases), sum(aliases.values())), (6, 18))

    def test_reject_changed_layout_source_and_methods(self):
        addr = 0x644b2f8
        pub = self.published
        window, candidate = pub.windows[addr], pub.candidates[addr]
        model = pub.layouts[candidate["layout"]]
        slots = model["model_relocations"]
        native = candidate["relocations"]
        for obj, change, error in [
                (window["source"], dict(offset=0), "registry source"),
                (window["source"], dict(path="tables.bin"), "registry source"),
                (window["source"], dict(body_sha256="0"*64), "registry source"),
                (window, dict(target_body_sha256="0"*64), "descriptor identity"),
                (window["relocations"], dict(pointer=["records", -1, "relocations"]), "registry pointer"),
                (candidate, dict(state="covered"), "Visit owner"),
                (candidate, dict(layout="n_24_8"), "receiver layout"),
                (candidate, dict(item_align=4), "receiver layout"),
                (candidate, dict(item_size=16), "receiver layout"),
                (candidate, dict(visit=candidate["children"]), "RELA bindings"),
                (candidate["code_references"][0], dict(window="other"), "reference sites"),
                (native[0], dict(addend=native[0]["addend"] ^ 1), "RELA bindings"),
                (native[1], dict(width=4), "RELA bindings"),
                (native[2], dict(kind=1), "RELA bindings"),
                (model, dict(source_offset=0), "model bytes"),
                (model, dict(model_relocations=slots[1:]), "model relocations"),
                (slots[1], dict(offset=16), "model relocations"),
                (slots[1], dict(addend=1), "model relocations"),
                (slots[2], dict(kind=8), "model relocations"),
                (slots[2], dict(symbol=slots[1]["symbol"]), "method symbol")]:
            with self.subTest(change=change), patch.dict(obj, change):
                with self.assertRaisesRegex(ValueError, error):
                    pub.check(self.by_va[addr], self.native[addr])

    def test_registry_coverage_and_pins(self):
        windows = list(self.published.windows.values())
        with self.assertRaisesRegex(ValueError, "coverage"):
            checker.selected_windows(windows[1:])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            checker.selected_windows(windows + [windows[0]])
        with self.assertRaisesRegex(ValueError, "coverage"):
            checker.selected_windows(windows + [dict(windows[0], address=windows[0]["address"]+8)])
        index_path = ROOT / "research/data-windows.json"
        index = json.loads(index_path.read_bytes())
        read = Path.read_bytes

        def substitute(path):
            return json.dumps(index).encode() if path == index_path else read(path)

        with patch.object(Path, "read_bytes", substitute):
            with patch.dict(index["targets"]["node115"], sha256="0"*64):
                with self.assertRaisesRegex(ValueError, "registry target"):
                    checker.Published()
            with patch.dict(index["evidence_sha256"], {checker.VISIT + "/model.bin": "0"*64}):
                with self.assertRaisesRegex(ValueError, "registry digest"):
                    checker.Published()
            index["shards"].append("research/data-windows/abci-exchange-descriptors.json")
            with self.assertRaisesRegex(ValueError, "duplicate Exchange shard"):
                checker.Published()

    def test_ownership_and_constructor_visit_drop(self):
        self.assertEqual(len(self.leas), 93)
        self.assertEqual(len(self.words), 236)
        fields = self.doc["receivers"]
        self.assertEqual((len(fields), len({r["rust_type"] for r in fields})), (59, 45))
        for parent in self.parents:
            va = parent["start"]
            group = [r for r in self.rows if r["launcher"] == va]
            ordinals = []
            for i, row in enumerate(group):
                addr = row["address"]
                table = parent["tables"][i]
                self.assertEqual(addr, int(table["destination"], 16))
                self.assertEqual(row["ordinals"], table["ordinals"])
                self.assertEqual(row["tag"], i+1)
                self.assertEqual(row["model"]["pc32_offset"], parent["relocations"][i]["offset"])
                self.assertIn(hex(va + row["model"]["pc32_offset"] - 3),
                              [site["instruction"] for site in row["sites"]])
                for site in row["sites"]:
                    pc = int(site["instruction"], 16)
                    lea = self.leas[pc]
                    self.assertIn(lea[:2], (b"\x48\x8d", b"\x4c\x8d"))
                    self.assertEqual(pc + 7 + struct.unpack_from("<i", lea, 3)[0], addr)
                slots = [r["offset"] for r in row["model"]["slots"]]
                self.assertIn(slots, ([0, 24, 32], [24, 32]))
                self.assertEqual(slots, [m["slot"] for m in parent["source_methods"][i]])
                self.assertEqual([self.words[addr+k] for k in slots],
                                 [(8, int(m["destination"], 16)) for m in table["methods"]])
                for p, name in zip(row["ordinals"], table["labels"], strict=True):
                    ordinals.append(p)
                    value = fields[p]
                    self.assertEqual((value["label"], value["tag"]), (name, row["tag"]))
                    self.assertEqual(value["capture_offset"], 8*(p+15) if p else 0)
                    self.assertEqual((value["size"], value["align"]),
                                     struct.unpack_from("<QQ", self.native[addr], 8))
                    self.assertEqual(value["drop_mask"], (1 << (i+1)) if 0 in slots else 0)
            self.assertEqual(sorted(ordinals), list(range(59)))

    def test_corrupt_data_and_rebindings(self):
        for row in self.rows:
            addr, off = row["address"], row["source_offset"]
            source, native = self.tables[off:off+40], self.native[addr]
            links = row["relocations"]
            masked = {r["offset"]+i for r in links for i in range(8)}
            for k in range(40):
                bad = bytearray(source)
                bad[k] ^= 1
                if k in masked:
                    with self.assertRaisesRegex(ValueError, "zero-filled"):
                        compare_data(bad, native, links, self.words, addr)
                else:
                    self.assertFalse(compare_data(bad, native, links, self.words, addr)["raw_equal"])
            for i, link in enumerate(links):
                # All three kinds of method have the same zero placeholder in the ELF.
                bad = links.copy()
                bad[i] = dict(link, addend=link["addend"] ^ 1)
                with self.assertRaisesRegex(ValueError, "differs"):
                    compare_data(source, native, bad, self.words, addr)
                del bad[i]
                with self.assertRaisesRegex(ValueError, "every dynamic relocation"):
                    compare_data(source, native, bad, self.words, addr)
