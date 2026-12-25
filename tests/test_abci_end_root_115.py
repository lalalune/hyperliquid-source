"""Check #115 end-root compiler windows with the repository's own x86 decoder."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-end-root"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import x86_115 as x86


def sha(data):
    return hashlib.sha256(data).hexdigest()


def signed(data, offset):
    return struct.unpack_from("<i", data, offset)[0]


class EndRoot115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = x86.load_image()
        cls.relative = cls.image.relative()
        cls.compiled = json.loads((PACKET / "compiled.json").read_bytes())
        cls.records = cls.compiled["records"]
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.windows = json.loads((ROOT / "research/byte-windows/abci-end-root.json").read_bytes())["windows"]

    def read(self, va, n):
        at = self.image.offset(va)
        return self.image.blob[at:at + n]

    def source(self, row):
        at = row["source_offset"]
        return self.blob[at:at + row["source_length"]]

    def test_complete_compiler_sections_and_fdes(self):
        self.assertEqual(self.compiled["target_sha256"], x86.SHA256)
        self.assertEqual([r["start"] for r in self.records], [0x5A07EC0, 0x5A08720])
        self.assertEqual(len(self.blob), 4280)
        self.assertNotEqual(self.source(self.records[0]), self.source(self.records[1]))
        for index, (r, window) in enumerate(zip(self.records, self.windows, strict=True)):
            start = r["start"]
            self.assertEqual(self.image.exact_fde(start), (start, start + 2140))
            self.assertEqual((window["start"], window["end"]), (start, r["end"]))
            self.assertEqual(window["component"], "abci")
            orig = window
            while orig.get("relocations") is None and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["relocations"]["pointer"], ["records", index, "relocations"])
            self.assertEqual(orig["source"]["offset"], index * 2140)
            self.assertEqual(orig["source"]["length"], 2140)
            body = self.read(start, 2140)
            source = self.source(r)
            self.assertEqual(sha(body), window["target_body_sha256"])
            self.assertEqual(sha(source), orig["source"]["body_sha256"])
            diff = byte_progress.compare(source, body, r["relocations"])
            self.assertEqual(diff, r["comparison"])
            self.assertEqual((diff["raw_equal_bytes"], diff["equal_non_relocation_bytes"]), (1920, 1872))
            self.assertTrue(diff["relocation_qualified"])
            self.assertFalse(diff["raw_equal"])
            bad = bytes([source[0] ^ 1]) + source[1:]
            self.assertFalse(byte_progress.compare(bad, body, r["relocations"])["relocation_qualified"])

    def test_decode_each_relocation_independently(self):
        for r in self.records:
            start = r["start"]
            rows = x86.decode_range(self.image, start, r["end"])
            self.assertEqual(len(rows), 434)
            operands = []
            for insn in rows:
                if insn.op == "call":
                    operands.append((insn.va, insn.va + insn.imm_at - start, insn.target))
                elif insn.rip_at is not None:
                    operands.append((insn.va, insn.va + insn.rip_at - start, insn.next + signed(insn.data, insn.rip_at)))
            self.assertEqual(Counter(x["kind"] for x in r["relocations"]), {2: 23, 4: 10, 9: 34})
            for (va, off, dest), field, link in zip(operands, r["relocations"], r["links"], strict=True):
                self.assertEqual(field, dict(offset=off, width=4, kind=link["kind"], addend=-4))
                self.assertEqual((hex(va), off, hex(dest)), (link["instruction"], link["offset"], link["effective_va"]))
                self.assertEqual(self.source(r)[off:off + 4], bytes(4))
                if "code" in link:
                    code = link["code"]
                    address = self.relative[dest] if field["kind"] == 9 else dest
                    self.assertEqual(code["start"], hex(address))
                    self.assertEqual(self.image.exact_fde(address), (address, address + code["bytes"]))
                    self.assertEqual(sha(self.read(address, code["bytes"])), code["sha256"])
                elif "literal_hex" in link:
                    data = bytes.fromhex(link["literal_hex"])
                    self.assertEqual(self.read(dest, len(data)), data)
                elif "text" in link:
                    length = int.from_bytes(self.read(dest + 8, 8), "little")
                    self.assertEqual(self.read(self.relative[dest], length), link["text"].encode())
                elif "methods" in link:
                    for method in link["methods"]:
                        self.assertEqual(hex(self.relative[dest + method["offset"]]), method["start"])
                elif "target_location" in link:
                    name, line, column = self.image.location(dest, self.relative)
                    self.assertEqual(link["target_location"], f'{"/".join(name.split("/")[-2:])}:{line}:{column}')
                elif "config_address" in link:
                    self.assertEqual(self.relative[dest], 0x64F06C0)
                else:
                    self.assertEqual(link["import_name"], {0x64DFE50: "pthread_detach", 0x63F0A50: "_Unwind_Resume"}[dest])

    def test_twin_calls_and_state_shift(self):
        first, second = self.records
        changed = [(a["offset"], a["effective_va"], b["effective_va"])
                   for a, b in zip(first["links"], second["links"], strict=True)
                   if a["effective_va"] != b["effective_va"]]
        self.assertEqual(changed, [(271, "0x548dad0", "0x548d8c0"), (351, "0x5485a60", "0x5485f80"),
                                   (1478, "0x56141f0", "0x56150d0")])
        one, two = map(self.source, self.records)
        words = []
        for i, (a, b) in enumerate(zip(one, two, strict=True)):
            if a != b and (not words or i >= words[-1] + 4):
                self.assertEqual(signed(two, i) - signed(one, i), 0xB70)
                words.append(i)
        self.assertEqual(len(words), 9)
        for r in self.records:
            self.assertEqual(len(r["callers"]), 2)
            for caller in r["callers"]:
                call = int(caller["call"], 16)
                self.assertEqual(self.image.fde(call)[0], int(caller["start"], 16))
                self.assertEqual(self.read(call, 1), b"\xe8")
                self.assertEqual(call + 5 + signed(self.read(call, 5), 1), r["start"])

    def test_unwind_pointers_instructions_and_call_sites(self):
        for r in self.records:
            meta = r["unwind"]
            frame, cie, lsda = [int(meta[name], 16) for name in ("fde", "cie", "lsda")]
            f = self.read(frame, 228)
            src = bytes.fromhex(meta["source_fde"])
            self.assertEqual(sha(f), meta["target_fde_sha256"])
            self.assertEqual(frame + 4 - signed(f, 4), cie)
            self.assertEqual(frame + 8 + signed(f, 8), r["start"])
            self.assertEqual(frame + 17 + signed(f, 17), lsda)
            self.assertEqual(f[:4] + f[12:17] + f[21:], src[:4] + src[12:17] + src[21:])
            data = self.read(cie, 32)
            src = bytes.fromhex(meta["source_cie"])
            self.assertEqual(sha(data), meta["target_cie_sha256"])
            self.assertEqual(data[:19] + data[23:], src[:19] + src[23:])
            self.assertEqual(self.relative[cie + 19 + signed(data, 19)], 0x5CAD7B0)
            self.assertEqual(self.read(lsda, 116).hex(), meta["lsda_hex"])
            self.assertEqual(len(meta["call_sites"]), 17)
            self.assertEqual(sum(site[3] for site in meta["call_sites"]), 3)

    def test_history_swap_is_invisible_to_byte_masks(self):
        mutants = self.compiled["controls"]
        for i, record in enumerate(self.records):
            for control in ("hour", "reused_time"):
                self.assertFalse(mutants[control][i]["relocation_qualified"])
            swapped = mutants["swapped_history"][i]
            self.assertTrue(swapped["relocation_qualified"])
            self.assertEqual(swapped["source_sha256"], record["source_body_sha256"])
            expected = {294: "7add_raw17h", 936: "8add_link17h"}
            names = {l["offset"]: l["source_symbol"] for l in record["links"]}
            for off, token in expected.items():
                self.assertIn(token, names[off])
                self.assertNotIn(token, swapped["history_symbols"][str(off)])


if __name__ == "__main__":
    unittest.main()
