#!/usr/bin/env python3
"""Identity-reader tests for tools/foundation_unworked_leaf.py.

Synthetic ELF/CIE/FDE fixtures are the positive controls; every malformed
spelling below was accepted by the previous ad-hoc readers. The saved packet
is read strictly (duplicate keys / float-aliased facts / manifest digests).
"""
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "foundation_unworked_leaf.py")
PACKET = os.path.join(
    ROOT, "research", "work-items", "RE-001-node115-unworked-leaf")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "foundation_unworked_leaf", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_elf(text_flags=0x6, text_type=1, eh_flags=0x2, dup=False,
             machine=62, etype=3, osabi=0):
    names = b"\x00.text\x00.eh_frame\x00.shstrtab\x00"
    secs = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (names.index(b".text"), text_type, text_flags, 0x1040, 64, 16,
             0, 0, 16, 0),
            (names.index(b".eh_frame"), 1, eh_flags, 0x2050, 80, 16,
             0, 0, 8, 0)]
    if dup:
        secs.append((names.index(b".text"), 8, 0x3, 0x9000, 0, 16,
                     0, 0, 1, 0))
    secs.append((names.index(b".shstrtab"), 3, 0, 0, 96, len(names),
                 0, 0, 1, 0))
    shoff = 128
    blob = bytearray(shoff + 64 * len(secs))
    blob[0:16] = b"\x7fELF\x02\x01\x01" + bytes([osabi, 0]) + b"\x00" * 7
    struct.pack_into("<HHI", blob, 16, etype, machine, 1)
    struct.pack_into("<Q", blob, 0x28, shoff)
    struct.pack_into("<HHHHHH", blob, 52, 64, 56, 0, 64, len(secs),
                     len(secs) - 1)
    blob[64:80] = b"\x90" * 16
    blob[96:96 + len(names)] = names
    for index, sec in enumerate(secs):
        struct.pack_into("<IIQQQQIIQQ", blob, shoff + index * 64, *sec)
    return bytes(blob)


CIE_ZPLR = (b"zPLR\x00" + bytes([1, 0x78, 16, 7, 0x9B])
            + b"\x00\x00\x00\x00" + bytes([0x9B, 0x1B]))


def cie_stream(cie_after_id, span=0x100,
               aug=bytes([4]) + struct.pack("<i", 0x40), tail=b""):
    body = bytes(4) + cie_after_id
    body += b"\x00" * (-len(body) % 4)
    cie = struct.pack("<I", len(body)) + body
    body_start = len(cie) + 4
    field_va = 0x2000 + body_start + 4
    fde_body = struct.pack("<Iii", body_start, 0x1A00000 - field_va, span) + aug
    fde_body += b"\x00" * (-len(fde_body) % 4)
    return cie + struct.pack("<I", len(fde_body)) + fde_body + tail


class IdentityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = load_tool()

    def parse(self, data):
        return self.tool.parse_eh_frame(data, 0, 0x2000, len(data))

    def test_elf_positive_and_section_identity(self):
        sections = self.tool.elf_sections(make_elf())
        text = self.tool.section_named(sections, ".text")
        self.assertEqual(text["addr"], 0x1040)
        self.assertEqual(text["flags"], 0x6)
        for kwargs in ({"text_flags": 0x3}, {"text_type": 8},
                       {"eh_flags": 0x6}, {"dup": True},
                       {"machine": 0x28}, {"etype": 1}, {"osabi": 9}):
            with self.assertRaises(ValueError, msg=repr(kwargs)):
                self.tool.elf_sections(make_elf(**kwargs))
        with self.assertRaises(ValueError):
            self.tool.elf_sections(bytearray(make_elf()))

    def test_real_binary_sections(self):
        path = "/bin/ls"
        if not os.path.isfile(path):
            self.skipTest("no /bin/ls")
        with open(path, "rb") as handle:
            blob = handle.read()
        if blob[:4] != b"\x7fELF":
            self.skipTest("no ELF /bin/ls")
        sections = self.tool.elf_sections(blob)
        text = self.tool.section_named(sections, ".text")
        self.assertTrue(text["flags"] & 0x4)
        self.assertFalse(text["flags"] & 0x1)

    def test_va_mapping_bounds(self):
        data = make_elf()
        sections = self.tool.elf_sections(data)
        section, offset = self.tool.va_to_offset(sections, 0x1040, 16)
        self.assertEqual(section["name"], ".text")
        self.assertEqual(offset, 64)
        with self.assertRaises(ValueError):
            self.tool.va_to_offset(sections, 0x1040, 17)
        with self.assertRaises(ValueError):
            self.tool.va_to_offset(sections, 0x9000)
        with self.assertRaises(ValueError):
            self.tool.section_named(sections, ".missing")

    def test_leb_and_encoding_identity(self):
        self.assertEqual(self.tool.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(self.tool.sleb(b"\x78", 0), (-8, 1))
        for fn, data in ((self.tool.uleb, b"\x80\x80\x00"),
                         (self.tool.sleb, b"\xff\x7f"),
                         (self.tool.uleb, b"\x80"),
                         (self.tool.uleb, b"")):
            with self.assertRaises(ValueError):
                fn(data, 0)
        raw = struct.pack("<i", 16)
        self.assertEqual(
            self.tool.read_encoded(raw, 0, 0x1B, 0x1000), (0x1010, 4))
        for enc in (0x9B, 0x3B, 0xFF, 0x1F):
            with self.assertRaises(ValueError, msg=hex(enc)):
                self.tool.read_encoded(raw, 0, enc, 0x1000)
        self.assertEqual(
            self.tool.read_range(struct.pack("<i", -5), 0, 0x1B), (-5, 4))
        with self.assertRaises(ValueError):
            self.tool.read_encoded(b"\x01", 0, 0x1B, 0x1000)

    def test_cie_identity(self):
        cies, fdes = self.parse(cie_stream(bytes([1]) + CIE_ZPLR))
        self.assertEqual(len(cies), 1)
        self.assertEqual([(f["start"], f["end"]) for f in fdes],
                         [(0x1A00000, 0x1A00100)])
        bad = [
            bytes([99]) + CIE_ZPLR,
            bytes([1]) + b"junk\x00" + bytes([1, 0x78, 16]),
            bytes([1]) + b"zRR\x00" + bytes([1, 0x78, 16, 2, 0x1B, 0x1B]),
            bytes([1]) + b"zR\x00" + bytes([0, 0x78, 16, 1, 0x1B]),
            bytes([1]) + b"zR\x00" + bytes([1, 0x78, 16, 1, 0x9B]),
            bytes([1]) + b"zR\x00" + bytes([1, 0x00, 16, 1, 0x1B]),
        ]
        for cie in bad:
            with self.assertRaises(ValueError, msg=repr(cie)):
                self.parse(cie_stream(cie))

    def test_eh_frame_stream_rejects(self):
        good = cie_stream(bytes([1]) + CIE_ZPLR)
        cases = [
            good + struct.pack("<I", 0) + b"GARBAGE!",
            good + b"xy",
            cie_stream(bytes([1]) + CIE_ZPLR, span=-5),
            cie_stream(bytes([1]) + CIE_ZPLR, span=0),
            cie_stream(bytes([1]) + CIE_ZPLR, aug=bytes([4, 1, 2])),
            cie_stream(bytes([1]) + CIE_ZPLR, aug=bytes([8]) + b"\x00" * 8),
            struct.pack("<IQ", 0xFFFFFFFF, 8) + bytes(12),
            struct.pack("<I", 1) + b"\x01\x00\x00\x00",
        ]
        for data in cases:
            with self.assertRaises(ValueError, msg=repr(data[:24])):
                self.parse(data)
        # An FDE naming a CIE that only appears later in the stream.
        body = bytes(4) + bytes([1]) + CIE_ZPLR
        body += b"\x00" * (-len(body) % 4)
        cie = struct.pack("<I", len(body)) + body
        fde_body = struct.pack("<Iii", 4 + len(cie) + 4, 0, 0x10)
        fde_body += bytes([4]) + struct.pack("<i", 0)
        fde_body += b"\x00" * (-len(fde_body) % 4)
        forward = struct.pack("<I", len(fde_body)) + fde_body + cie
        with self.assertRaises(ValueError):
            self.parse(forward)

    def test_objdump_identity(self):
        data = make_elf()
        sections = self.tool.elf_sections(data)
        good = " 1040:\t90 \tnop\n 1041:\t90 90 \tnop\n"
        self.assertEqual(self.tool.verify_objdump(good, data, sections), 2)
        bad = [
            "GARBAGE LINE\n 1040:\t90 \tnop\n",
            " 1040:\t90 \tnop\n 1040:\t90 \tnop\n",
            " 2050:\t00 \tnop\n",
            " 104A:\t90 \tnop\n 1040:\t90 \tnop\n",
            " 1040:\t90 \tnop\n 1042:\t90 \tnop\n",
            " 1040:\t90\n",
            "",
        ]
        for text in bad:
            with self.assertRaises((ValueError, AssertionError),
                                   msg=repr(text)):
                self.tool.verify_objdump(text, data, sections)
        with self.assertRaises(AssertionError):
            self.tool.verify_objdump(" 1040:\t91 \tnop\n", data, sections)

    def test_saved_packet_strict(self):
        self.assertTrue(os.path.isdir(PACKET), "missing packet " + PACKET)
        names = sorted(name for name in sorted(os.listdir(PACKET))
                       if os.path.isfile(os.path.join(PACKET, name)))
        self.assertEqual(names, ["MANIFEST.sha256", "README.md",
                                 "evidence.json", "frames.txt",
                                 "window.txt"])
        self.tool._verify_manifest(PACKET)
        evidence = self.tool._load_evidence(
            os.path.join(PACKET, "evidence.json"))
        derived = evidence["derived"]
        self.assertEqual(derived["target_sha256"], self.tool.TARGET_SHA256)
        self.assertEqual(derived["target_bytes"], self.tool.TARGET_BYTES)
        self.assertEqual(type(derived["target_bytes"]), int)
        self.assertEqual(derived["window"]["fde_count"], 67)
        self.assertEqual(derived["window"]["leaf_count"], 0)
        self.assertEqual(derived["smallest"]["start"], "0x1a0a030")
        self.assertEqual(derived["smallest"]["bytes"], 1769)
        self.assertIs(derived["smallest"]["at_or_below_leaf_limit"], False)
        expected_frames = "".join(
            "0x%x..0x%x bytes=%d sha256=%s\n"
            % (int(entry["start"], 16), int(entry["end"], 16),
               entry["bytes"], entry["sha256"])
            for entry in derived["window_fdes"])
        with open(os.path.join(PACKET, "frames.txt"), "rb") as handle:
            self.assertEqual(handle.read(), expected_frames.encode("ascii"))
        previous = None
        for entry in derived["window_fdes"]:
            start = int(entry["start"], 16)
            end = int(entry["end"], 16)
            self.assertEqual(end - start, entry["bytes"])
            if previous is not None:
                self.assertGreaterEqual(start, previous)
            previous = end

    def test_packet_tamper_rejected(self):
        tmp = tempfile.mkdtemp(prefix="unworked-leaf-packet-")
        try:
            for name in sorted(os.listdir(PACKET)):
                shutil.copyfile(os.path.join(PACKET, name),
                                os.path.join(tmp, name))
            self.tool._verify_manifest(tmp)
            with open(os.path.join(tmp, "frames.txt"), "a",
                      encoding="utf-8") as handle:
                handle.write("0x0..0x1 bytes=1 sha256=" + "0" * 64 + "\n")
            with self.assertRaises(AssertionError):
                self.tool._verify_manifest(tmp)
            evidence_path = os.path.join(tmp, "evidence.json")
            with open(evidence_path, "r", encoding="utf-8") as handle:
                evidence = json.load(handle)
            raw = json.dumps(evidence)
            with open(evidence_path, "w", encoding="utf-8") as handle:
                handle.write('{"task": "RE-001", ' + raw[1:])
            with self.assertRaises(AssertionError):
                self.tool._load_evidence(evidence_path)
            derived = evidence["derived"]
            aliased = json.loads(json.dumps(derived))
            aliased["window"]["fde_count"] = float(aliased["window"]["fde_count"])
            with self.assertRaises(AssertionError):
                self.tool._strict_equal(aliased, derived)
            extra = json.loads(json.dumps(derived))
            extra["extra"] = 1
            with self.assertRaises(AssertionError):
                self.tool._strict_equal(extra, derived)
            with open(os.path.join(PACKET, "evidence.json"), "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            self.assertEqual(len(digest), 64)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
