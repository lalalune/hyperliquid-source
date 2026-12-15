#!/usr/bin/env python3
"""Focused controls for the committed node #115 version-need checker.

The test loads tools/foundation_libstdcxx_abi.py as a module and runs its real
derive/authenticate/compare_packet path against the packet saved under
research/work-items/RE-002-node115-libstdcxx-abi/. The pinned capture is read
in place; it is never executed, copied or written. The environment variable
SLOP_SKIP_SLOW_TESTS is not consulted: a missing capture skips the class so
that offline tooling checks still run on machines without the pinned inputs.
"""

from __future__ import annotations

import importlib.util
import json
import os
import struct
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL_PATH = os.path.join(REPO_ROOT, "tools", "foundation_libstdcxx_abi.py")
PACKET = os.path.join(REPO_ROOT, "research", "work-items", "RE-002-node115-libstdcxx-abi")


def load_checker(path):
    spec = importlib.util.spec_from_file_location("foundation_libstdcxx_abi_under_test", path)
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load %s" % path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = load_checker(TOOL_PATH)
TARGET = CHECKER.target_path(REPO_ROOT)


@unittest.skipUnless(os.path.isfile(TARGET), "pinned node #115 capture is not materialized")
class FoundationLibstdcxxAbiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = CHECKER.read_bytes(TARGET)
        cls.digest = CHECKER.authenticate(cls.data)
        cls.result = {"target": {"sha256": cls.digest, "size": len(cls.data)}}
        cls.result.update(CHECKER.derive(cls.data))

    def saved_evidence(self):
        with open(os.path.join(PACKET, "evidence.json"), "r", encoding="utf-8") as handle:
            return json.load(handle)

    def test_derivation_matches_the_saved_packet(self):
        self.assertEqual(self.digest, CHECKER.TARGET_SHA256)
        self.assertEqual(len(self.data), CHECKER.TARGET_SIZE)
        self.assertEqual(self.result["dynsym"]["symbols"], 510)
        self.assertEqual(self.result["dynsym"]["version_indices"], 510)
        self.assertEqual(self.result["dynsym"]["version_carriers"], 498)
        self.assertEqual(self.result["dynsym"]["defined_nonempty_versioned"], 0)
        self.assertEqual(self.result["version_need"]["addr"], "0x370c")
        self.assertEqual(self.result["version_need"]["num"], 7)
        self.assertEqual(self.result["version_need"]["indices"], 53)
        self.assertEqual(self.result["needed"][0], "libstdc++.so.6")
        self.assertTrue(CHECKER.compare_packet(PACKET, self.result))

    def test_compare_packet_rejects_a_modified_record(self):
        evidence = self.saved_evidence()
        evidence["derived"]["dynsym"]["version_carriers"] += 1
        with tempfile.TemporaryDirectory() as temp:
            with open(os.path.join(temp, "evidence.json"), "w", encoding="utf-8") as handle:
                json.dump(evidence, handle)
            with self.assertRaises(CHECKER.DerivationError):
                CHECKER.compare_packet(temp, self.result)

    def test_compare_packet_rejects_a_missing_packet(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(CHECKER.DerivationError):
                CHECKER.compare_packet(temp, self.result)


def synthetic_elf(dynsym_entsize=24, versym_entsize=2):
    """Minimal ELF64 image that derive() accepts, for entry-size controls."""
    shdr = struct.Struct("<IIQQQQIIQQ")
    dynstr = b"\x00libstdc++.so.6\x00GLIBCXX_3.4\x00"
    blobs = [
        ("dynsym", b"\x00" * 48),
        ("dynstr", dynstr),
        ("versym", struct.pack("<HH", 0, 2)),
        ("verneed", struct.pack("<HHIII", 1, 1, 1, 16, 0)
         + struct.pack("<IHHII", 0, 0, 2, 16, 0)),
        ("text", b"\x90"),
    ]
    names = [b"", b".dynsym", b".dynstr", b".dynamic", b".gnu.version",
             b".gnu.version_r", b".text", b".shstrtab"]
    shstr = b""
    name_off = []
    for name in names:
        name_off.append(len(shstr))
        shstr += name + b"\x00"
    blobs.append(("shstr", shstr))
    offsets = {}
    cursor = 64
    for key, blob in blobs:
        offsets[key] = cursor
        cursor += len(blob)
    dynamic = b"".join(struct.pack("<qQ", tag, value) for tag, value in [
        (1, 1), (0x6FFFFFF0, offsets["versym"]),
        (0x6FFFFFFE, offsets["verneed"]), (0x6FFFFFFF, 1), (0, 0)])
    dyn_off = cursor
    cursor += len(dynamic)
    ehdr = bytearray(64)
    ehdr[:4] = b"\x7fELF"
    ehdr[4] = 2
    ehdr[5] = 1
    struct.pack_into("<Q", ehdr, 0x28, cursor)
    struct.pack_into("<H", ehdr, 0x3A, 64)
    struct.pack_into("<H", ehdr, 0x3C, 8)
    struct.pack_into("<H", ehdr, 0x3E, 7)
    data = bytearray(ehdr)
    for _key, blob in blobs:
        data += blob
    data += dynamic
    sections = [
        (0, 0, 0, 0, 0, 0),
        (name_off[1], 11, offsets["dynsym"], 48, dynsym_entsize, 0),
        (name_off[2], 3, offsets["dynstr"], len(dynstr), 0, 0),
        (name_off[3], 6, dyn_off, len(dynamic), 16, 0),
        (name_off[4], 0x6FFFFFFF, offsets["versym"], 4, versym_entsize, 0),
        (name_off[5], 0x6FFFFFFE, offsets["verneed"], 32, 0, 0),
        (name_off[6], 1, offsets["text"], 1, 0, 0),
        (name_off[7], 3, offsets["shstr"], len(shstr), 0, 0),
    ]
    for name, typ, offset, size, entsize, link in sections:
        data += shdr.pack(name, typ, 0, offset, offset, size, link, 0, 1, entsize)
    return bytes(data)


class SectionEntrySizeTest(unittest.TestCase):
    """Counts derive from section size, so a declared entry size that
    disagrees with the entry layout must be refused, not ignored."""

    def test_valid_entry_sizes_derive(self):
        result = CHECKER.derive(synthetic_elf())
        self.assertEqual(result["dynsym"]["symbols"], 2)
        self.assertEqual(result["dynsym"]["version_indices"], 2)
        self.assertEqual(result["needed"], ["libstdc++.so.6"])

    def test_dynsym_entry_size_mismatch_is_refused(self):
        with self.assertRaises(CHECKER.DerivationError):
            CHECKER.derive(synthetic_elf(dynsym_entsize=48))

    def test_versym_entry_size_mismatch_is_refused(self):
        with self.assertRaises(CHECKER.DerivationError):
            CHECKER.derive(synthetic_elf(versym_entsize=4))


if __name__ == "__main__":
    unittest.main()
