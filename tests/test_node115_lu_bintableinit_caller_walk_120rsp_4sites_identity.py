#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_bintableinit_caller_walk_120rsp_4sites.py.

Every validated reader gets positive controls (the spellings the packet
and prior corpus actually use keep working) and negative controls
(aliases, truncations, and silent-drop shapes raise ValueError, or land
in an explicit skipped list that is checked, never swallowed).
"""
import importlib.util
import os
import struct
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(
    ROOT, "tools", "node115_lu_bintableinit_caller_walk_120rsp_4sites.py")
_spec = importlib.util.spec_from_file_location("walk_120rsp_4sites", TOOL)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def synthetic_elf(eh=b"", rela_dyn=(), rela_plt=()):
    """Minimal ELF64-LE image: null, .eh_frame, .rela.dyn, .rela.plt,
    .text, .shstrtab sections, laid out back to back after the header."""
    names = [b"", b".eh_frame", b".rela.dyn", b".rela.plt", b".text",
             b".shstrtab"]
    shstr = b""
    name_off = []
    for name in names:
        name_off.append(len(shstr))
        shstr += name + b"\x00"
    rela = lambda types: b"".join(
        struct.pack("<QQq", 0x5000 + i * 8, t, 0)
        for i, t in enumerate(types))
    blobs = [b"", eh, rela(rela_dyn), rela(rela_plt), b"\x90" * 16, shstr]
    types = [0, 1, 4, 4, 1, 3]
    entsizes = [0, 0, 24, 24, 0, 0]
    addrs = [0, 0x4000, 0x5000, 0x6000, 0x7000, 0]
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4:7] = bytes([2, 1, 1])
    body = bytearray(header)
    offsets = []
    for blob in blobs:
        offsets.append(len(body) if blob else 0)
        body += blob
    body += b"\x00" * (-len(body) % 8)
    shoff = len(body)
    for i in range(len(names)):
        body += struct.pack(
            "<IIQQQQIIQQ", name_off[i], types[i], 0, addrs[i],
            offsets[i], len(blobs[i]), 0, 0, 1, entsizes[i])
    struct.pack_into("<Q", body, 0x28, shoff)
    struct.pack_into("<HHH", body, 0x3A, 64, len(names), len(names) - 1)
    return bytes(body)


def cie_fde(init=0x5000, rng=0x40, enc=0x1B, cie_id_delta=None,
            aug=b"zR", ca=1, aug_data=None, aug_len=None):
    if aug_data is None:
        aug_data = bytes([enc])
    if aug_len is None:
        aug_len = len(aug_data)
    # Recorded CIE order: version, augmentation string, code
    # alignment, data alignment, return-address register, then
    # augmentation length and augmentation data.
    cie_body = (bytes([1]) + aug + b"\x00"
                + bytes([ca, 0x78, 16, aug_len]) + aug_data)
    cie_total = len(cie_body) + 8
    cie_total += -cie_total % 8
    cie = struct.pack("<II", cie_total - 4, 0) + cie_body
    cie += b"\x00" * (cie_total - len(cie))
    fde_body = struct.pack("<iI", init - (0x4000 + len(cie) + 8), rng)
    delta = len(cie) + 4 if cie_id_delta is None else cie_id_delta
    fde_total = len(fde_body) + 8
    fde_total += -fde_total % 8
    fde = struct.pack("<II", fde_total - 4, delta) + fde_body
    fde += b"\x00" * (fde_total - len(fde))
    return cie + fde


class IdentityTest(unittest.TestCase):
    def test_ok_exact_bool_and_label(self):
        mod.PASS.clear(); mod.FAIL.clear()
        mod.ok("positive control", True)
        mod.ok("negative control", False, "detail")
        self.assertEqual(mod.PASS, ["positive control"])
        self.assertEqual(mod.FAIL, ["negative control"])
        for bad in ("yes", 1, 0, None):
            with self.assertRaises(ValueError):
                mod.ok("alias", bad)
        for bad in ("", " padded", 123, None):
            with self.assertRaises(ValueError):
                mod.ok(bad, True)

    def test_main_rejects_arguments(self):
        with self.assertRaises(ValueError):
            mod.main(["--help"])
        with self.assertRaises(ValueError):
            mod.main("argv")

    def test_leb_exact(self):
        self.assertEqual(mod.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(mod.sleb(b"\x7f", 0), (-1, 1))
        self.assertEqual(mod.sleb(b"\x80\x7f", 0), (-128, 2))
        for fn, buf in [(mod.uleb, b""), (mod.uleb, b"\x80"),
                        (mod.uleb, b"\x80\x00"),          # non-minimal
                        (mod.sleb, b"\xff\x7f"),          # non-minimal -1
                        (mod.uleb, b"\xff" * 10 + b"\x7f")]:
            with self.assertRaises(ValueError):
                fn(buf, 0)
        for bad_off in (True, -1, 1.0, "0"):
            with self.assertRaises(ValueError):
                mod.uleb(b"\x01", bad_off)
        with self.assertRaises(ValueError):
            mod.uleb("not-bytes", 0)

    def test_parse_elf_positive_and_aliases(self):
        img = synthetic_elf(eh=cie_fde(), rela_dyn=(8, 8, 1),
                            rela_plt=(7,))
        secs = mod.parse_elf(bytearray(img))
        self.assertEqual(secs[".eh_frame"][0], 0x4000)
        self.assertEqual(secs[".text"][2], 16)
        for mutate in (
                lambda b: b.__setitem__(4, 1),      # 32-bit class
                lambda b: b.__setitem__(5, 2),      # big-endian
                lambda b: b.__setitem__(6, 2),      # version
                lambda b: b.__setitem__(slice(0, 4), b"NOPE")):
            bad = bytearray(img); mutate(bad)
            with self.assertRaises(ValueError):
                mod.parse_elf(bytes(bad))
        with self.assertRaises(ValueError):
            mod.parse_elf(img[:40])
        with self.assertRaises(ValueError):
            mod.parse_elf("not-bytes")

    def test_eh_frame_fdes(self):
        img = synthetic_elf(eh=cie_fde())
        secs = mod.parse_elf(img)
        self.assertEqual(mod.eh_frame_fdes(img, secs), [(0x5000, 0x5040)])
        # Unknown CIE reference, wrong encoding, empty range, garbage
        # after the terminator: all raise instead of being skipped.
        for eh in (cie_fde(cie_id_delta=8), cie_fde(enc=0x03),
                   cie_fde(rng=0), cie_fde() + b"\x01\x00\x00\x00junk"):
            img = synthetic_elf(eh=eh)
            with self.assertRaises(ValueError):
                mod.eh_frame_fdes(img, mod.parse_elf(img))
        img = synthetic_elf(eh=cie_fde() + b"\x00" * 8)
        self.assertEqual(mod.eh_frame_fdes(img, mod.parse_elf(img)),
                         [(0x5000, 0x5040)])
        # aug_len != code alignment must still parse in recorded
        # order: a zR CIE with ca=4/aug_len=1, and a zPLR CIE
        # (P: encoding + 4-byte pointer, L: 1 byte, R: 1 byte,
        # so aug_len=7 with ca=1).
        for eh in (cie_fde(ca=4),
                   cie_fde(aug=b"zPLR",
                           aug_data=bytes([0x1B, 0, 0, 0, 0, 0x1B,
                                           0x1B]))):
            img = synthetic_elf(eh=eh)
            self.assertEqual(mod.eh_frame_fdes(img, mod.parse_elf(img)),
                             [(0x5000, 0x5040)])
        # An aug_len that does not tile the augmentation data
        # raises instead of landing on the R byte by coincidence.
        img = synthetic_elf(eh=cie_fde(aug_len=2))
        with self.assertRaises(ValueError):
            mod.eh_frame_fdes(img, mod.parse_elf(img))

    def test_rela_census(self):
        img = synthetic_elf(rela_dyn=(8, 8, 1, 8), rela_plt=(7, 8))
        self.assertEqual(mod.rela_census(img), (4, 3, 2))
        self.assertEqual(mod.rela_census(synthetic_elf()), (0, 0, 0))

    def test_records_exact_json(self):
        rec = mod._read_records(
            b'{"slug": "x", "n": 2382, "present": true, "xs": [1, "a"]}')
        self.assertEqual(rec["n"], 2382)
        self.assertIs(rec["present"], True)
        for bad in (b'{"n": 2382.0}', b'{"n": null}', b'{"n": NaN}',
                    b'{"n": 1, "n": 2}', b'[1, 2]', b'{"n": 1} trailing',
                    b'\xff\xfe{}'):
            with self.assertRaises(ValueError):
                mod._read_records(bad)

    def test_manifest_entries(self):
        digest = "a" * 64
        text = "%s  records.json\n%s  ../../../tools/x.py\n" % (digest,
                                                               digest)
        self.assertEqual(mod._manifest_entries(text),
                         [(digest, "records.json"),
                          (digest, "../../../tools/x.py")])
        for bad in ("%s *records.json\n" % digest,          # binary marker
                    "%s  /etc/passwd\n" % digest,           # absolute
                    "%s  ../../../../etc/passwd\n" % digest,  # escapes root
                    "%s  records.json\n%s  records.json\n" % (digest,
                                                              digest),
                    "%s records.json\n" % digest,           # one space
                    "%s  records.json" % digest,            # no newline
                    "%s  MANIFEST.sha256\n" % digest):
            with self.assertRaises(ValueError):
                mod._manifest_entries(bad)

    def test_collect_ranges_and_skipped(self):
        out, skipped = [], []
        mod.collect_ranges({
            "exhibits": [{"range": "0x1000..0x1100"},
                         {"start": "0X2000", "end": "0x2100"},
                         {"range": " 0x3000..0x3100 (256 bytes) "},
                         {"range": "0x4000..0x4000"},      # empty: skipped
                         {"range": "0x5000..0x4f00"},      # reversed
                         "not-a-record",
                         {"name": "no-range"}],
            "window": {"range": "0x6000..0x6100"},
            "cited": [{"range": "0x7000..0x7100"}],       # skip key
        }, out, skipped)
        self.assertEqual(out, [(0x1000, 0x1100), (0x2000, 0x2100),
                               (0x3000, 0x3100), (0x6000, 0x6100)])
        # Every malformed exhibit is counted, none silently dropped.
        self.assertEqual(len(skipped), 4)
        self.assertTrue(all(type(s) is tuple and len(s) == 2
                            for s in skipped))
        out, skipped = [], []
        mod.collect_ranges({"exhibits": {"a": {"range": "0x1000..0x1100"}}},
                           out, skipped)
        self.assertEqual((out, skipped), ([(0x1000, 0x1100)], []))
        out, skipped = [], []
        mod.collect_ranges({"exhibits": 42}, out, skipped)
        self.assertEqual((out, len(skipped)), ([], 1))
        with self.assertRaises(ValueError):
            mod.collect_ranges({}, (), [])

    def test_strict_lines_tiling(self):
        text = ("artifacts/node/115/hl-node:     file format elf64-x86-64\n"
                "\nDisassembly of section .text:\n\n"
                "0000000000001000 <sym>:\n"
                " 1000:\t41 57                \tpush   %r15\n"
                " 1002:\te8 00 00 00 00       \tcall   2000 <sym+0x1000>\n"
                " 1007:\tc3                   \tret\n")
        strict, end = mod.strict_lines(text)
        self.assertEqual([a for a, _m, _o in strict],
                         [0x1000, 0x1002, 0x1007])
        self.assertEqual(end, 0x1008)
        self.assertEqual(mod._direct_target(strict[1][2], "call"), 0x2000)
        # Continuation byte lines tile onto the previous instruction.
        text2 = (" 1000:\t48 b8 01 02 03 04 05 \tmovabs $0x1,%rax\n"
                 " 1007:\t06 07 08 \n"
                 " 100a:\tc3                   \tret\n")
        strict, end = mod.strict_lines(text2)
        self.assertEqual((len(strict), end), (2, 0x100B))
        for bad in (
                text.replace("push", "PUSH"),            # upper mnemonic
                text.replace(" 1002:", " 1003:"),        # gap
                text.replace(" 1002:", " 1000:"),        # duplicate
                text.replace("41 57", "41 5"),           # odd byte column
                "garbage line\n", ""):
            with self.assertRaises(ValueError):
                mod.strict_lines(bad)
        with self.assertRaises(ValueError):
            mod._direct_target("*%rax", "call")
        self.assertIsNone(mod._branch_target("*%rax", "call"))
        self.assertEqual(mod._branch_target("2000 <sym>", "call"), 0x2000)
        with self.assertRaises(ValueError):
            mod._direct_target("2000 <sym> extra", "call")

    def test_tables_and_scalars(self):
        mod._validate_tables()
        self.assertEqual(mod._range_pair(0x1000, 0x1100), (0x1000, 0x1100))
        for lo, hi in ((0x1100, 0x1000), (0x1000, 0x1000), (True, 0x1100),
                       (0x1000, float(0x1100))):
            with self.assertRaises(ValueError):
                mod._range_pair(lo, hi)
        self.assertEqual(mod._parse_range("0x1000..0x1100 (256 bytes)"),
                         (0x1000, 0x1100))
        with self.assertRaises(ValueError):
            mod._parse_range("0x1000..0x1100 (255 bytes)")
        with self.assertRaises(ValueError):
            mod._parse_hex("1000")
        self.assertEqual(mod._parse_hex("0X1000"), 0x1000)


if __name__ == "__main__":
    unittest.main()
