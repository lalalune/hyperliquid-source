import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal96 as tool  # noqa: E402
from elf_index import sections  # noqa: E402

PARAMS = (0xCCCCCCCD, 0x199999999999999A, 0xCCCCCCCCCCCCCCCD)
BASE = 0x3be4000


def build(section_rows):
    names = b"\0"
    offsets = []
    for name, *_ in section_rows:
        offsets.append(len(names))
        names += name.encode() + b"\0"
    shstr_name = len(names)
    names += b".shstrtab\0"
    blob = bytearray(64)
    rows = [(0, 0, 0, 0, 0, 0)]
    for (name, typ, flags, addr, content), name_off in zip(section_rows, offsets):
        offset = len(blob)
        if typ != 8:
            blob += content
        rows.append((name_off, typ, flags, addr, offset, len(content)))
    shstr_offset = len(blob)
    blob += names
    rows.append((shstr_name, 3, 0, 0, shstr_offset, len(names)))
    shoff = len(blob)
    for name_off, typ, flags, addr, offset, size in rows:
        blob += struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr,
                            offset, size, 0, 0, 8, 0)
    blob[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01" + bytes(10), 2, 62, 1,
        BASE, 0, shoff, 0, 64, 0, 0, 64, len(rows), len(rows) - 1)
    return bytes(blob)


def rela(entries, tail=b""):
    return b"".join(struct.pack("<QQq", slot, (sym << 32) | typ, add)
                    for slot, typ, add, *rest in entries
                    for sym in [rest[0] if rest else 0]) + tail


def eh_frame(va):
    # CIE zR (pcrel|sdata4 FDE pointers), one FDE START..END, terminator.
    cie_body = bytes([1]) + b"zR\0" + bytes([1, 0x78, 16, 1, 0x1B])
    cie = struct.pack("<II", 4 + len(cie_body), 0) + cie_body
    fde_at = va + len(cie)
    raw = tool.START - (fde_at + 8)
    fde_body = struct.pack("<iiB", raw, tool.END - tool.START, 0)
    fde = struct.pack("<II", 4 + len(fde_body), 4 + len(cie)) + fde_body
    return cie + fde + struct.pack("<I", 0)


def image(*, rela_rows=None, extra=(), mutate=None):
    body = bytearray(tool.END - BASE + 0x100)
    for va, expected in tool.ANCHORS.items():
        raw = bytes.fromhex(expected)
        body[va - BASE:va - BASE + len(raw)] = raw
    if mutate is not None:
        body[mutate - BASE] ^= 0xFF
    rows = [(".text", 1, 6, BASE, bytes(body)),
            (".eh_frame", 1, 2, 0x3bf0000, eh_frame(0x3bf0000)),
            (".bss", 8, 3, 0x3c00000, bytes(0x40)),
            (".debug", 1, 0, 0x3c10000, b"DEBUG!" + bytes(0x3A))]
    rows += list(rela_rows if rela_rows is not None else
                 [(".rela.dyn", 4, 2, 0x3c20000,
                   rela([(0x64E4D00, 8, tool.START),
                         (0x64E4D08, 6, 0, 3)]))])
    rows += list(extra)
    return build(rows)


class Decimal96IdentityTest(unittest.TestCase):
    def test_positive_synthetic_identity(self):
        data = image()
        record = tool.analyze(data, authenticate=False)
        self.assertEqual(record["start"], hex(tool.START))
        self.assertEqual(record["end"], hex(tool.END))
        self.assertEqual(record["fde"]["start"], tool.START)
        self.assertEqual(record["fde"]["end"], tool.END)
        self.assertEqual(record["converter_binding"][0]["slot_va"],
                         hex(0x64E4D00))
        self.assertEqual(record["converter_binding"][0]["target_va"],
                         hex(tool.START))
        self.assertEqual(tool.parameters(data), PARAMS)
        # The bytearray counterfactual spelling reads the same image.
        self.assertEqual(tool.parameters(bytearray(data)), PARAMS)
        self.assertEqual(
            tool.analyze(bytearray(data), authenticate=False), record)
        changed = bytearray(data)
        off, _ = tool.mapped(data, sections(data), 0x3BE4C79, 8)
        changed[off:off + 8] = (0).to_bytes(8, "little")
        witness = (10, 0, 0, 1 << 16)
        self.assertNotEqual(
            tool.limb_relation(*witness, tool.parameters(data)),
            tool.limb_relation(*witness, tool.parameters(changed)))
        with self.assertRaises(ValueError):
            tool.analyze(changed, authenticate=False)

    def test_mapped_refuses_unallocated_and_inexact_spellings(self):
        data = image()
        secs = sections(data)
        self.assertEqual(tool.mapped(data, secs, tool.START, 4)[1],
                         data[tool.mapped(data, secs, tool.START, 4)[0]:
                              tool.mapped(data, secs, tool.START, 4)[0] + 4])
        for va, size in ((0x3C00000, 4),      # SHT_NOBITS .bss
                         (0x3C10000, 6),      # non-allocated .debug
                         (True, 1), (tool.START, 0), (tool.START, -1),
                         (tool.START, 1.0), (tool.START, True), (-1, 1),
                         (float(tool.START), 4)):
            with self.assertRaises(ValueError, msg=(va, size)):
                tool.mapped(data, secs, va, size)
        for bad_secs in ({}, [{}], None, "secs",
                         [dict(secs[1], extra=1)],
                         [dict(secs[1], flags=True)],
                         [dict(secs[1], size=-1)]):
            with self.assertRaises(ValueError, msg=repr(bad_secs)[:60]):
                tool.mapped(data, bad_secs, tool.START, 4)
        for bad_data in ("x" * 100, None, 123, [1, 2]):
            with self.assertRaises(ValueError, msg=repr(bad_data)[:40]):
                tool.mapped(bad_data, secs, tool.START, 4)
            with self.assertRaises(ValueError, msg=repr(bad_data)[:40]):
                tool.digest(bad_data)
        overlap = image(extra=[(".text2", 1, 6, BASE, bytes(0x100))])
        with self.assertRaises(ValueError):
            tool.mapped(overlap, sections(overlap), BASE, 4)

    def test_parameters_are_opcode_anchored(self):
        # Flipping a prefix byte leaves the immediate bytes intact:
        # the old reader still attested the parameters.
        for site in (0x3BE4C71, 0x3BE4C77, 0x3BE4C81):
            with self.assertRaises(ValueError, msg=hex(site)):
                tool.parameters(image(mutate=site))
        for bad in ("image", None, 123):
            with self.assertRaises(ValueError, msg=repr(bad)):
                tool.parameters(bad)

    def test_rela_reader_refuses_ambiguous_or_malformed_sections(self):
        good = (".rela.dyn", 4, 2, 0x3C20000,
                rela([(0x64E4D00, 8, tool.START)]))
        variants = [
            [],  # binding only in .rela.plt below
            [good, (".rela.dyn", 4, 2, 0x3C21000,
                    rela([(0x64E4D00, 8, tool.START)]))],
            [(".rela.dyn", 1, 2, 0x3C20000,
              rela([(0x64E4D00, 8, tool.START)]))],
            [(".rela.dyn", 4, 0, 0x3C20000,
              rela([(0x64E4D00, 8, tool.START)]))],
            [(".rela.dyn", 4, 2, 0x3C20000,
              rela([(0x64E4D00, 8, tool.START)], tail=b"x"))],
            [(".rela.dyn", 4, 2, 0x3C20000,
              rela([(0x64E4D00, 8, tool.START),
                    (0x64E4D00, 8, tool.START)]))],
            [(".rela.dyn", 4, 2, 0x3C20000,
              rela([(0x64E4D01, 8, tool.START)]))],
            [(".rela.dyn", 4, 2, 0x3C20000,
              rela([(0x64E4D00, 8, -1)]))],
            [(".rela.dyn", 4, 2, 0x3C20000,
              rela([(0x64E4D00, 8, tool.START, 7)]))],
            [(".rela.dyn", 4, 2, 0x3C20000,
              rela([(0x64E4D08, 8, tool.START)]))],
        ]
        for rows in variants:
            data = image(rela_rows=rows,
                         extra=[(".rela.plt", 4, 66, 0x3C22000,
                                 rela([(0x64E4D00, 8, tool.START)]))])
            with self.assertRaises(ValueError, msg=rows):
                tool.analyze(data, authenticate=False)

    def test_exact_domains_and_entry_points(self):
        data = image()
        for bad in (0, 1, "no", None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                tool.analyze(data, authenticate=bad)
        for bad in (123, None, "hl-node"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                tool.validate(bad)
        # Over-width parameter words are ones the binary cannot carry.
        for params in ((1 << 32, PARAMS[1], PARAMS[2]),
                       (PARAMS[0], 1 << 64, PARAMS[2]),
                       (PARAMS[0], PARAMS[1], 1 << 64),
                       (True, PARAMS[1], PARAMS[2]),
                       (PARAMS[0], -1, PARAMS[2]),
                       [PARAMS[0], PARAMS[1], PARAMS[2]],
                       (PARAMS[0], PARAMS[1])):
            with self.assertRaises(ValueError, msg=repr(params)[:60]):
                tool.limb_relation(0, 0, 10, 1 << 16, params)
        # Zeroed operands still compute: the counterfactual oracle.
        self.assertEqual(tool.limb_relation(10, 0, 0, 1 << 16, (0, 0, 0)),
                         (1 << 16, 0, 10, 0))

    def test_real_binary_controls(self):
        for path in ("/bin/ls", "/usr/bin/python3.12"):
            try:
                data = pathlib.Path(path).read_bytes()
            except OSError:
                continue
            secs = sections(data)
            text = next(s for s in secs if s["name"] == ".text")
            off, raw = tool.mapped(data, secs, text["address"], 4)
            self.assertEqual(raw, data[off:off + 4])
            records = tool._rela_records(data, secs)
            self.assertTrue(records)
            self.assertTrue(all(slot % 8 == 0 for slot in records))


if __name__ == "__main__":
    unittest.main()
