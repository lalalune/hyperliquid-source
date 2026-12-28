#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_bintableinit_caller_walk_60rsp_4sites.py.

Every validated reader gets positive controls (the spellings the packet
and prior corpus actually use keep working) and negative controls
(aliases, truncations, and silent-drop shapes raise ValueError, or land
in an explicit skipped list that is checked, never swallowed).
"""
import hashlib
import importlib.util
import os
import struct
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(
    ROOT, "tools", "node115_lu_bintableinit_caller_walk_60rsp_4sites.py")
_spec = importlib.util.spec_from_file_location("walk_60rsp_4sites", TOOL)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)
PACKET = os.path.join(ROOT, "research", "work-items", mod.SLUG)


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
            aug=b"zR"):
    if aug == b"zR":
        aug_data = bytes([enc])
    elif aug == b"zPLR":
        aug_data = (bytes([0x9B]) + struct.pack("<i", 0x1234)
                    + bytes([0x1B, enc]))
    else:
        raise ValueError("unsupported synthetic augmentation: %r" % aug)
    cie_body = (bytes([1]) + aug + b"\x00"
                + bytes([1, 0x78, 16, len(aug_data)]) + aug_data)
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
    def test_check_exact_bool_and_label(self):
        mod.PASS, mod.FAIL = 0, 0
        mod.check("positive control", True)
        mod.check("negative control", False, "detail")
        self.assertEqual((mod.PASS, mod.FAIL), (1, 1))
        for bad in ("yes", 1, 0, None):
            with self.assertRaises(ValueError):
                mod.check("alias", bad)
        for bad in ("", " padded", 123, None):
            with self.assertRaises(ValueError):
                mod.check(bad, True)

    def test_main_argv_exact(self):
        for bad in (["--help"], ["--root"], ["--root", ""],
                    ["extra", "--root", "/tmp"], ["--root", "/tmp", "x"],
                    "argv", [123], None):
            self.assertEqual(mod.main(bad), 2)

    def test_parse_addr_exact(self):
        self.assertEqual(
            mod.parse_addr(" 6365660:\tf3 0f 1e fa          \tendbr64"),
            0x6365660)
        self.assertEqual(mod.parse_addr(" 63656ae:\t00 00 "), 0x63656AE)
        self.assertIsNone(mod.parse_addr(""))
        self.assertIsNone(mod.parse_addr("Disassembly of section .text:"))
        self.assertIsNone(mod.parse_addr("0000000006365660 <sym>:"))
        for bad in ("06365660: zz", "6365660garbage", "6365660:",
                    " 06365660:\tc3                   \tret", 123, None):
            with self.assertRaises(ValueError):
                mod.parse_addr(bad)

    def test_leb_exact(self):
        self.assertEqual(mod.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(mod.sleb(b"\x7f", 0), (-1, 1))
        self.assertEqual(mod.sleb(b"\x80\x7f", 0), (-128, 2))
        for fn, buf in [(mod.uleb, b""), (mod.uleb, b"\x80"),
                        (mod.uleb, b"\x80\x00"),
                        (mod.sleb, b"\xff\x7f"),
                        (mod.uleb, b"\xff" * 10 + b"\x7f")]:
            with self.assertRaises(ValueError):
                fn(buf, 0)
        for bad_off in (True, -1, 1.0, "0"):
            with self.assertRaises(ValueError):
                mod.uleb(b"\x01", bad_off)
        with self.assertRaises(ValueError):
            mod.uleb("not-bytes", 0)

    def test_parse_elf_sections_positive_and_aliases(self):
        img = synthetic_elf(eh=cie_fde(), rela_dyn=(8, 8, 1),
                            rela_plt=(7,))
        secs = mod.parse_elf_sections(bytearray(img))
        self.assertEqual(secs[".eh_frame"][0], 0x4000)
        self.assertEqual(secs[".text"][2], 16)
        for mutate in (
                lambda b: b.__setitem__(4, 1),
                lambda b: b.__setitem__(5, 2),
                lambda b: b.__setitem__(6, 2),
                lambda b: b.__setitem__(slice(0, 4), b"NOPE")):
            bad = bytearray(img)
            mutate(bad)
            with self.assertRaises(ValueError):
                mod.parse_elf_sections(bytes(bad))
        with self.assertRaises(ValueError):
            mod.parse_elf_sections(img[:40])
        with self.assertRaises(ValueError):
            mod.parse_elf_sections(b"")
        with self.assertRaises(ValueError):
            mod.parse_elf_sections("not-bytes")

    def test_parse_eh_fdes(self):
        img = synthetic_elf(eh=cie_fde())
        secs = mod.parse_elf_sections(img)
        self.assertEqual(mod.parse_eh_fdes(img, secs[".eh_frame"]),
                         [(0x5000, 0x5040)])
        img = synthetic_elf(eh=cie_fde(aug=b"zPLR"))
        self.assertEqual(
            mod.parse_eh_fdes(img,
                              mod.parse_elf_sections(img)[".eh_frame"]),
            [(0x5000, 0x5040)])
        for eh in (cie_fde(cie_id_delta=8), cie_fde(enc=0x03),
                   cie_fde(aug=b"zPLR", enc=0x03),
                   cie_fde(rng=0), cie_fde() + b"\x01\x00\x00\x00junk",
                   b"\x00\x00\x00\x00\xff\xff\xff\xff" + b"\x00" * 8):
            img = synthetic_elf(eh=eh)
            with self.assertRaises(ValueError):
                mod.parse_eh_fdes(
                    img, mod.parse_elf_sections(img)[".eh_frame"])
        img = synthetic_elf(eh=cie_fde() + b"\x00" * 8)
        self.assertEqual(
            mod.parse_eh_fdes(img,
                              mod.parse_elf_sections(img)[".eh_frame"]),
            [(0x5000, 0x5040)])
        with self.assertRaises(ValueError):
            mod.parse_eh_fdes(img, (0x4000, 0))
        with self.assertRaises(ValueError):
            mod.parse_eh_fdes(img, (True, 0, 16))

    def test_node115_personality_cie_tiles(self):
        # The #115 CIE at 0x103d604: "zPLR" with 7 augmentation bytes
        # 9b 11244b05 1b 1b, so 0x9b (indirect pcrel sdata4) is 4 bytes.
        cie = bytes.fromhex("1c0000000000000001" "7a504c5200" "017810"
                            "07" "9b11244b05" "1b1b" "0c070890010000")
        fde = struct.pack("<IIiI", 20, len(cie) + 4,
                          0x5000 - (0x4000 + len(cie) + 8), 0x40)
        img = synthetic_elf(eh=cie + fde + b"\x00" * 8)
        self.assertEqual(
            mod.parse_eh_fdes(img,
                              mod.parse_elf_sections(img)[".eh_frame"]),
            [(0x5000, 0x5040)])
        # A personality of any other width no longer tiles the 7 bytes.
        for enc in (0x9A, 0x9C, 0x90):
            bad = cie.replace(b"\x9b\x11", bytes([enc, 0x11]))
            img = synthetic_elf(eh=bad + fde + b"\x00" * 8)
            with self.assertRaises(ValueError):
                mod.parse_eh_fdes(
                    img, mod.parse_elf_sections(img)[".eh_frame"])
        for enc, size in ((0x00, 8), (0x02, 2), (0x03, 4), (0x04, 8),
                          (0x0A, 2), (0x0B, 4), (0x0C, 8), (0x1B, 4),
                          (0x9B, 4)):
            self.assertEqual(mod._read_encoded(bytes(16), 2, enc, 16),
                             2 + size)
            with self.assertRaises(ValueError):
                mod._read_encoded(bytes(16), 17 - size, enc, 16)
        self.assertEqual(mod._read_encoded(b"\x80\x01\x00", 0, 0x01, 3), 2)
        for enc in (0x05, 0x07, 0x08, 0x0D, 0x0F, 0xFF, True):
            with self.assertRaises(ValueError):
                mod._read_encoded(bytes(16), 0, enc, 16)

    def test_rela_census(self):
        img = synthetic_elf(rela_dyn=(8, 8, 1, 8), rela_plt=(7, 8))
        self.assertEqual(mod.rela_census(img), (4, 3, 2))
        self.assertEqual(mod.rela_census(synthetic_elf()), (0, 0, 0))

    def test_records_exact_json(self):
        rec = mod._read_records(
            b'{"slug": "x", "n": 1607, "present": true, "xs": [1, "a"]}')
        self.assertEqual(rec["n"], 1607)
        self.assertIs(rec["present"], True)
        for bad in (b'{"n": 1607.0}', b'{"n": null}', b'{"n": NaN}',
                    b'{"n": 1, "n": 2}', b'[1, 2]', b'{"n": 1} trailing',
                    b'\xff\xfe{}'):
            with self.assertRaises(ValueError):
                mod._read_records(bad)

    def test_manifest_entries(self):
        digest = "a" * 64
        text = "%s  records.json\n%s  ../../../tools/x.py\n" % (digest,
                                                               digest)
        self.assertEqual(mod._manifest_entries(text, PACKET, ROOT),
                         [(digest, "records.json"),
                          (digest, "../../../tools/x.py")])
        for bad in ("%s *records.json\n" % digest,
                    "%s  /etc/passwd\n" % digest,
                    "%s  ../../../../etc/passwd\n" % digest,
                    "%s  records.json\n%s  records.json\n" % (digest,
                                                              digest),
                    "%s records.json\n" % digest,
                    "%s  records.json" % digest,
                    "%s  MANIFEST.sha256\n" % digest,
                    "%s  Records.json\n" % digest.upper()):
            with self.assertRaises(ValueError):
                mod._manifest_entries(bad, PACKET, ROOT)

    def test_collect_ranges_and_skipped(self):
        out, skipped = [], []
        mod.collect_ranges({
            "exhibits": [{"range": "0x1000..0x1100"},
                         {"start": "0x2000", "end": "0x2100"},
                         {"range": " 0x3000..0x3100 (256 bytes) "},
                         {"range": [16384, "0x4100"]},
                         {"range": "0x5000..0x5000"},
                         {"range": "0x6000..0x5f00"},
                         {"range": [True, 0x7100]},
                         {"range": [28672.0, 0x8100]},
                         "not-a-record",
                         {"name": "no-range"}],
            "window": {"start": "0x9000", "end": "0x9100"},
            "cited": [{"range": "0xa000..0xa100"}],
        }, out, {"cited"}, skipped)
        self.assertEqual(out, [(0x1000, 0x1100), (0x2000, 0x2100),
                               (0x3000, 0x3100), (0x4000, 0x4100),
                               (0x9000, 0x9100)])
        self.assertEqual(len(skipped), 6)
        self.assertTrue(all(type(s) is tuple and len(s) == 2
                            for s in skipped))
        out, skipped = [], []
        mod.collect_ranges({"exhibits": {"a": {"range": "0x1000..0x1100"}}},
                           out, set(), skipped)
        self.assertEqual((out, skipped), ([(0x1000, 0x1100)], []))
        out, skipped = [], []
        mod.collect_ranges({"exhibits": 42}, out, set(), skipped)
        self.assertEqual((out, len(skipped)), ([], 1))
        # Without a skipped sink, malformed records raise, not vanish.
        with self.assertRaises(ValueError):
            mod.collect_ranges({"exhibits": [42]}, [], set())
        with self.assertRaises(ValueError):
            mod.collect_ranges({}, (), set(), [])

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
        text2 = (" 1000:\t48 b8 01 02 03 04 05 \tmovabs $0x1,%rax\n"
                 " 1007:\t06 07 08 \n"
                 " 100a:\tc3                   \tret\n")
        strict, end = mod.strict_lines(text2)
        self.assertEqual((len(strict), end), (2, 0x100B))
        for bad in (
                text.replace("push", "PUSH"),
                text.replace(" 1002:", " 1003:"),
                text.replace(" 1002:", " 1000:"),
                text.replace("41 57", "41 5"),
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
        self.assertEqual(mod._recorded_range("0x1000..0x1100 (256 bytes)"),
                         (0x1000, 0x1100))
        with self.assertRaises(ValueError):
            mod._recorded_range("0x1000..0x1100 (255 bytes)")

    def test_packet_recomputes(self):
        with open(os.path.join(PACKET, "records.json"), "rb") as fh:
            rec = mod._read_records(fh.read())
        self.assertEqual(rec["slug"], mod.SLUG)
        self.assertEqual(rec["window"]["start"], "0x6365660")
        self.assertEqual(rec["window"]["end"], "0x63673d9")
        own, own_skipped = [], []
        mod.collect_ranges(rec, own, mod.SKIP_KEYS, own_skipped)
        self.assertEqual(own_skipped, [])
        self.assertIn((mod.WINDOW_START, mod.WINDOW_END), own)
        with open(os.path.join(
                PACKET, "bintableinit_caller_walk_60rsp_4sites.objdump.txt"),
                "rb") as fh:
            txt = mod._decode_text(fh.read(), "objdump exhibit")
        strict, strict_end = mod.strict_lines(txt)
        self.assertEqual((strict[0][0], strict_end, len(strict)),
                         (mod.WINDOW_START, mod.WINDOW_END, 1607))
        calls = [(a, mod._branch_target(ops, "call"))
                 for a, mn, ops in strict if mn == "call"]
        self.assertEqual(len(calls), 66)
        self.assertEqual([a for a, t in calls if t == mod.BIN_TARGET],
                         [s["site"] for s in mod.BTI_SITES])
        self.assertEqual([a for a, t in calls if t == mod.MISS_TARGET],
                         mod.MISS_SITES)
        self.assertEqual([a for a, mn, _o in strict if mn == "ret"],
                         [0x63658E6])
        self.assertEqual(
            len([a for a, mn, _o in strict if mn == "bsr"]), 10)
        by_addr = {a: (mn, ops) for a, mn, ops in strict}
        for s in mod.BTI_SITES:
            self.assertEqual(by_addr[s["block"]],
                             ("lea", "0x60(%%rsp),%%%s" % s["arg_reg"]))
            self.assertEqual(
                [a for a, mn, ops in strict
                 if mn == "je"
                 and mod._direct_target(ops, "je") == s["block"]],
                [s["je"]])
        self.assertEqual(by_addr[0x63656A7], ("mov", "%fs:0x28,%rax"))
        self.assertEqual(by_addr[0x63656B0], ("mov", "%rax,0x1e8(%rsp)"))
        with open(os.path.join(PACKET, "MANIFEST.sha256"), "rb") as fh:
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-lu-bintableinit-caller-4sites-walk-60rsp/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node115_lu_bintableinit_caller_walk_60rsp_4sites.py', '../../../tests/test_node115_lu_bintableinit_caller_walk_60rsp_4sites_identity.py', '../../../tools/node115_lu_bintableinit_caller_walk_60rsp_4sites.py', 'EVIDENCE.md', 'README.md', 'bintableinit_caller_walk_60rsp_4sites.hex', 'bintableinit_caller_walk_60rsp_4sites.objdump.txt', 'records.json'])
            entries = mod._manifest_entries(
                mod._decode_text(fh.read(), "MANIFEST.sha256"),
                PACKET, ROOT)
        self.assertEqual(len(entries), 8)
        self.assertIn(
            "../../../tests/test_node115_lu_bintableinit_caller_walk"
            "_60rsp_4sites_identity.py",
            [name for _digest, name in entries])
        for digest, name in entries:
            path = os.path.normpath(os.path.join(PACKET, name))
            with open(path, "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(),
                                 digest, name)

    def test_real_elf_positive_control(self):
        for path in ("/bin/ls",):
            if not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            secs = mod.parse_elf_sections(data)
            if ".eh_frame" in secs:
                fdes = mod.parse_eh_fdes(data, secs[".eh_frame"])
                self.assertTrue(fdes)
                self.assertEqual(fdes, sorted(fdes))


if __name__ == "__main__":
    unittest.main()
