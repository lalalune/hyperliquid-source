#!/usr/bin/env python3
"""Validated-identity controls for the FDE body checker at 0x2d00810.

Synthetic readelf output and packets only; the pinned target is not needed.
Well-formed identity spellings must derive the exact .text/FDE/packet, and
every malformed or aliasing spelling must be refused.
"""

import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "tools" / "foundation_fde_body_2d00810.py"


def load_checker():
    spec = importlib.util.spec_from_file_location(
        "foundation_fde_body_2d00810", CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load_checker()


def section_row(index, name, stype="PROGBITS", addr=0, off=0, size=0,
                entsize=0, flags="", link=0, info=0, align=1, raw=None):
    if raw is not None:
        return raw
    return (
        "  [%2d] %-17s %-15s %016x %06x %06x %02x %3s %2d %3d %2d"
        % (index, name, stype, addr, off, size, entsize, flags,
           link, info, align)
    )


def section_table(rows=None, count=None):
    if rows is None:
        rows = [
            section_row(0, "", "NULL", align=0),
            section_row(1, ".text", addr=M.TEXT_VA, off=M.TEXT_OFF,
                        size=M.TEXT_SIZE, flags="AX", align=16),
            section_row(2, ".eh_frame", addr=0x2000000, off=0x1FFF000,
                        size=0x500000, flags="A", align=8),
            section_row(3, ".shstrtab", "STRTAB", off=0x64F0000,
                        size=0x100, align=1),
        ]
    if count is None:
        count = len(rows)
    lines = [
        "There are %d section headers, starting at offset 0x64f1000:" % count,
        "",
        "Section Headers:",
        "  [Nr] Name              Type            Address          Off    "
        "Size   ES Flg Lk Inf Al",
    ] + rows + ["", "Key to Flags:", "  W (write), A (alloc)"]
    return "\n".join(lines) + "\n"


def evidence():
    return {
        "task": "RE-001",
        "question": "q",
        "target": "artifacts/node/115/hl-node",
        "target_sha256": M.PINNED_SHA256,
        "target_size_bytes": M.TARGET_SIZE,
        "window": {
            "start": "0x%x" % M.WINDOW_START,
            "end": "0x%x" % M.WINDOW_END,
            "size_bytes": M.WINDOW_SIZE,
            "file_offset": "0x%x" % M.FILE_OFFSET,
            "body_sha256": M.BODY_SHA256,
            "covered": False,
        },
        "fde_record": M.FDE_RECORD,
        "text_section": {
            "va": "0x%x" % M.TEXT_VA,
            "file_offset": "0x%x" % M.TEXT_OFF,
            "size": "0x%x" % M.TEXT_SIZE,
        },
        "objdump_line_count": M.OBJDUMP_LINE_COUNT,
        "call_edge": {
            "instruction_va": "0x%x" % M.CALL_VA,
            "instruction_bytes": M.CALL_INSTRUCTION_BYTES_STR,
            "opcode": M.CALL_OPCODE_STR,
            "displacement_bytes_le": M.CALL_DISP_BYTES_STR,
            "displacement_signed_le": M.CALL_DISP_SIGNED_STR,
            "displacement_decimal": M.CALL_DISP_DECIMAL,
            "next_instruction_va": "0x%x" % M.CALL_NEXT_VA,
            "target_va": "0x%x" % M.CALL_TARGET_VA,
            "derivation": "0x%x + (%s) = 0x%x" % (
                M.CALL_NEXT_VA, M.CALL_DISP_SIGNED_STR, M.CALL_TARGET_VA),
            "callee_label": M.CALL_CALLEE_LABEL,
            "caller_ownership": "unknown",
        },
        "selection_rule": "s",
        "ownership": "unknown",
        "re_derived_by_checker": list(M._RE_DERIVED),
        "recorded_not_re_derived": list(M._RECORDED_NOT_RE_DERIVED),
        "limits": "l",
    }


class SectionReaderTest(unittest.TestCase):
    def test_well_formed_table_derives_text(self):
        self.assertEqual(
            M.text_section_from(section_table()),
            (M.TEXT_VA, M.TEXT_OFF, M.TEXT_SIZE))

    def test_malformed_tables_refused(self):
        good = section_table()
        text_row = section_row(
            1, ".text", addr=M.TEXT_VA, off=M.TEXT_OFF, size=M.TEXT_SIZE,
            flags="AX", align=16)
        cases = {
            "writable text": good.replace("AX", "WAX"),
            "non-exec text": good.replace("AX", "A "),
            "nobits text": good.replace("PROGBITS", "NOBITS  ", 1),
            "unknown type": good.replace("PROGBITS", "PROGBITX", 1),
            "duplicate text": section_table(rows=[
                section_row(0, "", "NULL", align=0), text_row,
                section_row(2, ".text", addr=0x3000000, off=0x2FFF000,
                            size=0x100, flags="AX", align=16)]),
            "count mismatch": section_table(count=9),
            "index gap": good.replace("[ 2]", "[ 7]"),
            "uppercase hex": good.replace("0000000001419300",
                                          "000000000141930A"),
            "short address": good.replace("0000000001419300", "1419300"),
            "padded offset": good.replace("1418300", "01418300"),
            "entsize": good.replace("4fd7700 00", "4fd7700 10"),
            "link": good.replace("AX  0   0 16", "AX  1   0 16"),
            "align not power of two": good.replace("0 16", "0 24"),
            "flag order": good.replace("AX", "XA"),
            "duplicate flag": good.replace("AX", "AAX"),
            "junk line": "junk ] .text PROGBITS 1419300 1418300 4fd7700\n",
            "crlf": good.replace("\n", "\r\n"),
            "no count": good.split("\n", 1)[1],
            "empty": "",
            "non-string": None,
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                self.assertIsNone(M.text_section_from(text))


class FdeReaderTest(unittest.TestCase):
    def stream(self, record=None):
        record = M.FDE_RECORD if record is None else record
        return (
            "Contents of the .eh_frame section:\n\n"
            "0039672c 0000000000000014 00000000 CIE \"zR\" cf=1 df=-8 ra=16\n"
            + record + "\n"
            "00000018 0000000000000014 0000001c FDE cie=00000000 "
            "pc=0000000000006d30..0000000000006d56\n"
        )

    def test_well_formed_record_derives(self):
        self.assertEqual(M.fde_record_from(self.stream()), M.FDE_RECORD)

    def test_malformed_records_refused(self):
        cases = {
            "garbage": "garbage FDE pc=0000000002d00810..0000000002d009ef x",
            "duplicate": None,
            "bad cie": M.FDE_RECORD.replace("cie=0039672c", "cie=ffffffff"),
            "bad cie pointer": M.FDE_RECORD.replace("0015c994", "0015c995"),
            "short length": M.FDE_RECORD.replace("0000000000000050",
                                                 "0000000000000008"),
            "unaligned length": M.FDE_RECORD.replace("0000000000000050",
                                                     "0000000000000052"),
            "uppercase": M.FDE_RECORD.upper().replace("FDE", "FDE")
            .replace("CIE=", "cie=").replace("PC=", "pc="),
            "trailing": M.FDE_RECORD + " extra",
            "wrong pc end": M.FDE_RECORD.replace("2d009ef", "2d009f0"),
            "missing": "no records here",
        }
        for name, record in cases.items():
            with self.subTest(name=name):
                if name == "duplicate":
                    text = self.stream() + M.FDE_RECORD + "\n"
                elif name == "missing":
                    text = record
                else:
                    text = self.stream(record)
                self.assertIsNone(M.fde_record_from(text))


class EvidenceReaderTest(unittest.TestCase):
    def test_well_formed_packet_accepted(self):
        self.assertEqual(
            M.check_evidence(evidence(), M.FDE_RECORD), 0)

    def test_aliasing_and_mismatched_packets_refused(self):
        def mutate(path, value):
            def apply(data):
                node = data
                for key in path[:-1]:
                    node = node[key]
                if value is _DELETE:
                    del node[path[-1]]
                else:
                    node[path[-1]] = value
            return apply

        cases = {
            "size float": mutate(["window", "size_bytes"], 479.0),
            "size bool": mutate(["window", "size_bytes"], True),
            "disp float": mutate(["call_edge", "displacement_decimal"],
                                 -3009502.0),
            "extra top": mutate(["evil"], 1),
            "extra window": mutate(["window", "evil"], 1),
            "extra edge": mutate(["call_edge", "evil"], 1),
            "missing top": mutate(["limits"], _DELETE),
            "target size": mutate(["target_size_bytes"], 1),
            "target size float": mutate(["target_size_bytes"],
                                        float(M.TARGET_SIZE)),
            "text va": mutate(["text_section", "va"], "0x0"),
            "text extra": mutate(["text_section", "evil"], 1),
            "fde record": mutate(["fde_record"], "junk"),
            "covered true": mutate(["window", "covered"], True),
            "covered int": mutate(["window", "covered"], 0),
            "objdump str": mutate(["objdump_line_count"], "132"),
            "objdump float": mutate(["objdump_line_count"], 132.0),
            "derivation": mutate(["call_edge", "derivation"], "junk"),
            "callee label": mutate(["call_edge", "callee_label"], "junk"),
            "task": mutate(["task"], "RE-002"),
            "target": mutate(["target"], "elsewhere"),
            "re-derived list": mutate(["re_derived_by_checker"], []),
            "recorded list": mutate(["recorded_not_re_derived"], []),
            "question empty": mutate(["question"], ""),
            "window not object": mutate(["window"], []),
            "edge not object": mutate(["call_edge"], "x"),
        }
        for name, apply in cases.items():
            with self.subTest(name=name):
                data = evidence()
                apply(data)
                self.assertEqual(M.check_evidence(data, M.FDE_RECORD), 1)

    def test_derived_record_mismatch_refused(self):
        self.assertEqual(
            M.check_evidence(evidence(), "some other record"), 1)

    def test_strict_json_identity(self):
        text = json.dumps(evidence())
        self.assertIsNotNone(M.load_evidence_text(text))
        self.assertIsNone(M.load_evidence_text(
            '{"task": "RE-001", "task": "RE-002"}'))
        self.assertIsNone(M.load_evidence_text('{"x": NaN}'))
        self.assertIsNone(M.load_evidence_text('{"x": Infinity}'))
        self.assertIsNone(M.load_evidence_text('{"x": -Infinity}'))
        self.assertIsNone(M.load_evidence_text("not json"))
        self.assertIsNone(M.load_evidence_text(None))


class _Delete:
    pass


_DELETE = _Delete()


if __name__ == "__main__":
    unittest.main()
