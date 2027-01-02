#!/usr/bin/env python3
"""Identity-reader tests for tools/foundation_largest_fde_band1b.py.

Synthetic ELF/CIE/FDE fixtures are the positive controls; every malformed
spelling below was accepted by the previous ad-hoc readers. The saved packet
is read strictly (duplicate keys / NaN / unsorted manifest rejected).
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import struct
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TOOL = REPO / "tools" / "foundation_largest_fde_band1b.py"
PACKET = REPO / "research" / "work-items" / "RE-001-node115-largest-fde-band1b"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "foundation_largest_fde_band1b", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_elf(text_flags=0x6, text_type=1, eh_flags=0x2, dup=False,
             machine=62, etype=3, osabi=0):
    names = b"\x00.text\x00.eh_frame\x00.shstrtab\x00"
    off_text = names.index(b".text")
    off_eh = names.index(b".eh_frame")
    off_sh = names.index(b".shstrtab")
    text, eh = b"\x90" * 16, b"\x00" * 16
    text_off, eh_off = 64, 80
    names_off = eh_off + len(eh)
    shoff = (names_off + len(names) + 7) & ~7
    secs = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (off_text, text_type, text_flags, 0x1040, text_off, len(text),
             0, 0, 16, 0),
            (off_eh, 1, eh_flags, 0x2050, eh_off, len(eh), 0, 0, 8, 0)]
    if dup:
        secs.append((off_text, 8, 0x3, 0x9000, 0, 16, 0, 0, 1, 0))
    secs.append((off_sh, 3, 0, 0, names_off, len(names), 0, 0, 1, 0))
    blob = bytearray(shoff + 64 * len(secs))
    blob[0:16] = b"\x7fELF\x02\x01\x01" + bytes([osabi, 0]) + b"\x00" * 7
    struct.pack_into("<HHI", blob, 16, etype, machine, 1)
    struct.pack_into("<Q", blob, 0x28, shoff)
    struct.pack_into("<HHHHHH", blob, 52, 64, 56, 0, 64, len(secs),
                     len(secs) - 1)
    blob[text_off:text_off + len(text)] = text
    blob[eh_off:eh_off + len(eh)] = eh
    blob[names_off:names_off + len(names)] = names
    for index, sec in enumerate(secs):
        struct.pack_into("<IIQQQQIIQQ", blob, shoff + index * 64, *sec)
    return bytes(blob)


CIE_BODY = (bytes(4) + bytes([1]) + b"zPLR\x00" + bytes([1, 0x78, 16, 7, 0x9B])
            + b"\x00\x00\x00\x00" + bytes([0x9B, 0x1B]) + b"\x00" * 7)


def record(body):
    assert len(body) % 4 == 0
    return struct.pack("<I", len(body)) + body


def make_stream(span=0x100, aug=bytes([4]) + struct.pack("<i", 0x40),
                cie_body=CIE_BODY):
    cie_rec = record(cie_body)
    fde_off = len(cie_rec)
    body_start = fde_off + 4
    field_va = 0x2000 + body_start + 4
    fde_body = struct.pack("<Iii", body_start, 0x1D00000 - field_va, span) + aug
    fde_body += b"\x00" * (-len(fde_body) % 4)
    return cie_rec + record(fde_body), fde_off


class IdentityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = load_tool()

    def test_elf_positive_and_section_identity(self):
        sections = self.tool.read_sections(make_elf())
        self.assertEqual(sections[".text"]["addr"], 0x1040)
        self.assertEqual(sections[".eh_frame"]["flags"], 0x2)
        for kwargs in ({"text_flags": 0x3}, {"text_type": 8},
                       {"eh_flags": 0x6}, {"dup": True},
                       {"machine": 0x28}, {"etype": 1}, {"osabi": 9}):
            with self.assertRaises(AssertionError, msg=repr(kwargs)):
                self.tool.read_sections(make_elf(**kwargs))
        with self.assertRaises(AssertionError):
            self.tool.read_sections(bytearray(make_elf()))

    def test_real_binary_sections(self):
        path = Path("/bin/ls")
        if not path.is_file() or path.read_bytes()[:4] != b"\x7fELF":
            self.skipTest("no ELF /bin/ls")
        sections = self.tool.read_sections(path.read_bytes())
        self.assertTrue(sections[".text"]["flags"] & 0x4)
        self.assertFalse(sections[".text"]["flags"] & 0x1)

    def test_leb_and_raw_bounds(self):
        self.assertEqual(self.tool.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(self.tool.sleb(b"\x78", 0), (-8, 1))
        for fn, data in ((self.tool.uleb, b"\x80\x80\x00"),
                         (self.tool.sleb, b"\xff\x7f"),
                         (self.tool.uleb, b"\x80"),
                         (self.tool.uleb, b"")):
            with self.assertRaises(AssertionError):
                fn(data, 0)
        with self.assertRaises(AssertionError):
            self.tool.read_raw(b"\x01", 0, 0x03)
        with self.assertRaises(AssertionError):
            self.tool.read_raw(b"\x01\x00\x00\x00", 0, True)

    def test_decode_pointer_encodings(self):
        raw = struct.pack("<i", 16)
        self.assertEqual(self.tool.decode_pointer(raw, 0, 0x1B, 0x1000),
                         (0x1010, 4))
        for enc in (0x9B, 0xFF, 0x3B, 0x1F):
            with self.assertRaises(AssertionError, msg=hex(enc)):
                self.tool.decode_pointer(raw, 0, enc, 0x1000)

    def test_cie_identity(self):
        cie = self.tool.parse_cie(CIE_BODY)
        self.assertEqual(cie["augmentation"], "zPLR")
        self.assertEqual(cie["fde_encoding"], 0x1B)
        self.assertEqual(cie["lsda_encoding"], 0x9B)
        bad = [
            CIE_BODY[:4] + bytes([99]) + CIE_BODY[5:],
            bytes(4) + bytes([1]) + b"zRR\x00" + bytes([1, 0x78, 16, 2, 0x1B, 0x1B]) + b"\x00" * 2,
            bytes(4) + bytes([1]) + b"junk\x00" + bytes([1, 0x78, 16]),
            bytes(4) + bytes([1]) + b"zR\x00" + bytes([0, 0x78, 16, 1, 0x1B]),
            bytes(4) + bytes([1]) + b"zR\x00" + bytes([1, 0x78, 16, 1, 0x9B]),
            CIE_BODY[:12],
        ]
        for body in bad:
            with self.assertRaises(AssertionError, msg=repr(body)):
                self.tool.parse_cie(body)

    def test_eh_frame_stream_positive(self):
        stream, fde_off = make_stream()
        cies, fdes = self.tool.parse_eh_frame(
            stream + struct.pack("<I", 0) + b"\x00" * 4, 0x2000)
        self.assertEqual(len(cies), 1)
        self.assertEqual([(f["start"], f["end"]) for f in fdes],
                         [(0x1D00000, 0x1D00100)])
        record_at, size = self.tool.parse_record_at(stream, 0x2000, cies, fde_off)
        self.assertEqual(record_at["start"], 0x1D00000)
        self.assertGreater(size, 4)
        with self.assertRaises(AssertionError):
            self.tool.parse_record_at(stream, 0x2000, cies, 0)
        with self.assertRaises(AssertionError):
            self.tool.parse_record_at(stream, 0x2000, cies, len(stream) + 4)

    def test_eh_frame_stream_rejects(self):
        stream, _ = make_stream()
        cases = [
            stream + struct.pack("<I", 0) + b"GARBAGE!",
            struct.pack("<I", 1) + b"\x01\x00\x00\x00",
            struct.pack("<I", 0xFFFFFFFF) + b"\x00" * 12,
            b"\x00" + stream,
            make_stream(span=-5)[0],
            make_stream(span=0)[0],
            make_stream(aug=bytes([4, 1, 2]))[0],
            make_stream(aug=bytes([8]) + b"\x00" * 8)[0],
        ]
        for data in cases:
            with self.assertRaises(AssertionError, msg=repr(data[:24])):
                self.tool.parse_eh_frame(data, 0x2000)

    def good_facts(self):
        tool = self.tool
        return {
            "target_sha256": tool.TARGET_SHA256,
            "target_size": tool.TARGET_SIZE,
            "text": {"va": tool.TEXT_VA, "offset": tool.TEXT_OFFSET,
                     "size": tool.TEXT_SIZE},
            "eh_frame": {"va": tool.EH_VA, "offset": tool.EH_OFFSET,
                         "size": tool.EH_SIZE},
            "cie_count": tool.CIE_COUNT,
            "fde_count": tool.FDE_COUNT,
            "band": [tool.BAND_LO, tool.BAND_HI],
            "band_fde_count": tool.BAND_FDE_COUNT,
            "chosen": {
                "start": tool.CHOSEN_START, "end": tool.CHOSEN_END,
                "bytes": tool.CHOSEN_BYTES,
                "file_offset": tool.CHOSEN_FILE_OFFSET,
                "sha256": tool.CHOSEN_SHA256,
                "fde_record_offset": tool.FDE_RECORD_OFFSET,
                "cie_record_offset": tool.CIE_RECORD_OFFSET,
                "cie_augmentation": tool.CIE_AUGMENTATION,
                "cie_fde_encoding": tool.CIE_FDE_ENCODING,
            },
            "frames_line": tool.FRAMES_LINE,
            "head_hex": tool.HEAD_HEX,
            "candidates": [
                {"start": a, "end": b, "bytes": c, "sha256": d}
                for a, b, c, d in tool.CANDIDATES
            ],
        }

    def test_check_strict_identity(self):
        facts = self.good_facts()
        self.assertTrue(self.tool.check(copy.deepcopy(facts)))
        mutations = []
        bad = copy.deepcopy(facts); bad["target_size"] = float(bad["target_size"]); mutations.append(bad)
        bad = copy.deepcopy(facts); bad["cie_count"] = 3.0; mutations.append(bad)
        bad = copy.deepcopy(facts); bad["chosen"]["start"] = float(bad["chosen"]["start"]); mutations.append(bad)
        bad = copy.deepcopy(facts); bad["head_hex"] = " ".join(["zz"] * 160); mutations.append(bad)
        bad = copy.deepcopy(facts); bad["extra"] = True; mutations.append(bad)
        bad = copy.deepcopy(facts); bad["chosen"]["extra"] = 1; mutations.append(bad)
        bad = copy.deepcopy(facts); bad["candidates"][0]["bytes"] = float(bad["candidates"][0]["bytes"]); mutations.append(bad)
        bad = copy.deepcopy(facts); bad["band"] = tuple(bad["band"]); mutations.append(bad)
        for mutated in mutations:
            with self.assertRaises(AssertionError):
                self.tool.check(mutated)

    def test_analyze_and_window_reject_types(self):
        with self.assertRaises(AssertionError):
            self.tool.analyze(bytearray(b"x"))
        with self.assertRaises(AssertionError):
            self.tool.analyze(b"x")
        facts = self.good_facts()
        facts["chosen"]["bytes"] = float(facts["chosen"]["bytes"])
        with self.assertRaises(AssertionError):
            self.tool.window_bytes(b"\x00" * 8, facts)
        with self.assertRaises(AssertionError):
            self.tool.corruption_controls(b"\x00", self.good_facts(),
                                          {"fdes": [], "cies": {},
                                           "record_bytes": 0x6C, "extra": 1})

    def test_saved_packet_strict(self):
        self.assertTrue(PACKET.is_dir(), "missing packet {}".format(PACKET))
        names = sorted(p.name for p in sorted(PACKET.iterdir()) if p.is_file())
        self.assertEqual(names, ["MANIFEST.sha256", "README.md", "evidence.json"])
        manifest = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        listed = []
        for line in manifest.splitlines():
            digest, sep, name = line.partition("  ")
            self.assertTrue(sep and len(digest) == 64)
            listed.append(name)
            self.assertEqual(
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(listed, ["README.md", "evidence.json"])

        def no_duplicates(pairs):
            out = {}
            for key, value in pairs:
                self.assertNotIn(key, out)
                out[key] = value
            return out

        def no_constants(value):
            raise AssertionError("non-JSON constant " + value)

        evidence = json.loads(
            (PACKET / "evidence.json").read_text(encoding="utf-8"),
            object_pairs_hook=no_duplicates, parse_constant=no_constants)
        self.assertEqual(evidence["target_size"], self.tool.TARGET_SIZE)
        self.assertEqual(type(evidence["target_size"]), int)
        self.assertEqual(evidence["band_fde_count"], self.tool.BAND_FDE_COUNT)
        self.assertEqual(evidence["frames_line"], self.tool.FRAMES_LINE)
        self.assertEqual(evidence["window"]["head_hex"], self.tool.HEAD_HEX)
        self.assertEqual(len(evidence["candidates"]), 10)
        self.assertEqual(evidence["chosen"]["sha256"], self.tool.CHOSEN_SHA256)


if __name__ == "__main__":
    unittest.main()
