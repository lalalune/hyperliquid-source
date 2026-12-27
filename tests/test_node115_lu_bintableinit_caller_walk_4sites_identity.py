#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_bintableinit_caller_walk_4sites.py.

Every validated reader gets positive controls (the spellings the packet
actually uses keep working) and negative controls (aliases,
truncations, and silent-drop shapes raise ValueError, or land in an
explicit skipped list that is checked, never swallowed).
"""
import hashlib
import importlib.util
import os
import struct
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(
    ROOT, "tools", "node115_lu_bintableinit_caller_walk_4sites.py")
_spec = importlib.util.spec_from_file_location("walk_4sites", TOOL)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)
PACKET = os.path.join(ROOT, "research", "work-items", mod.SLUG)


def synthetic_elf(eh=b"", rela_dyn=(), rela_plt=()):
    """Minimal ELF64-LE x86-64 image: null, .eh_frame, .rela.dyn,
    .rela.plt, .text, .shstrtab sections after the header."""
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
    struct.pack_into("<HI", header, 0x12, 0x3E, 1)
    struct.pack_into("<H", header, 0x34, 64)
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
            offsets[i], len(blobs[i]), 0, 0, 1 if i else 0, entsizes[i])
    struct.pack_into("<Q", body, 0x28, shoff)
    struct.pack_into("<HHH", body, 0x3A, 64, len(names), len(names) - 1)
    return bytes(body)


def cie_fde(init=0x5000, rng=0x40, enc=0x1B, cie_id_delta=None):
    # Recorded CIE order: version, "zR", code alignment, data
    # alignment, return register, augmentation length, encoding.
    cie_body = bytes([1]) + b"zR\x00" + bytes([1, 1, 0x78, 1, enc])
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
        with self.assertRaises(ValueError):
            mod.check("detail alias", True, 123)

    def test_identity_not_membership_metaclass_eq(self):
        # A value that merely *equals* the recorded one (subclass or
        # metaclass __eq__) must not alias it: readers check type
        # identity, never membership/equality.
        class EvilInt(int):
            def __eq__(self, other):
                return True

            __hash__ = int.__hash__

        class EvilMeta(type):
            def __eq__(cls, other):
                return True

        class Evil(metaclass=EvilMeta):
            def __eq__(self, other):
                return True

        self.assertTrue(EvilInt(0) == 2228)
        with self.assertRaises(ValueError):
            mod._int(EvilInt(2228), "count", 0, 1 << 20)
        with self.assertRaises(ValueError):
            mod.check("evil verdict", Evil())
        with self.assertRaises(ValueError):
            mod._exact_int_field({"fde": {"bytes": EvilInt(2228)}},
                                 ("fde", "bytes"), 2228)
        with self.assertRaises(ValueError):
            mod._recorded_range([EvilInt(0x1000), 0x1100])
        # Positive control: the exact int still reads.
        self.assertEqual(mod._int(2228, "count", 0, 1 << 20), 2228)

    def test_main_argv_exact(self):
        for bad in (["--help"], ["--root"], ["--root", ""],
                    ["extra"], ["--root", "/tmp", "x"], "argv", [123]):
            self.assertEqual(mod.main(bad), 2)

    def test_parse_addr_exact(self):
        self.assertEqual(
            mod.parse_addr(" 63cb150:\t41 57                \tpush   %r15"),
            0x63CB150)
        self.assertEqual(mod.parse_addr(" 63cb17a:\t00 00 "), 0x63CB17A)
        self.assertIsNone(mod.parse_addr(""))
        self.assertIsNone(mod.parse_addr("Disassembly of section .text:"))
        self.assertIsNone(mod.parse_addr("00000000063cb150 <sym>:"))
        for bad in ("063cb150: zz", "63cb150garbage", "63cb150:",
                    " 063cb150:\tc3                   \tret", 123, None):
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
                lambda b: b.__setitem__(4, 1),          # 32-bit class
                lambda b: b.__setitem__(5, 2),          # big-endian
                lambda b: b.__setitem__(0x12, 0x28),    # other machine
                lambda b: b.__setitem__(0x34, 32),      # header size
                lambda b: struct.pack_into("<H", b, 0x3E, 0),  # shstrndx 0
        ):
            bad = bytearray(img)
            mutate(bad)
            with self.assertRaises(ValueError):
                mod.parse_elf_sections(bytes(bad))
        with self.assertRaises(ValueError):
            mod.parse_elf_sections(img[:40])
        with self.assertRaises(ValueError):
            mod.parse_elf_sections("not-bytes")

    def test_parse_eh_fdes(self):
        img = synthetic_elf(eh=cie_fde())
        secs = mod.parse_elf_sections(img)
        self.assertEqual(mod.parse_eh_fdes(img, secs[".eh_frame"]),
                         [(0x5000, 0x5040)])
        # Wrong CIE encoding / unknown CIE / reversed range refused.
        for eh in (cie_fde(enc=0x00), cie_fde(cie_id_delta=4),
                   cie_fde(rng=0)):
            bad = synthetic_elf(eh=eh)
            with self.assertRaises(ValueError):
                mod.parse_eh_fdes(bad, mod.parse_elf_sections(bad)
                                  [".eh_frame"])
        with self.assertRaises(ValueError):
            mod.parse_eh_fdes(img, [0x4000, 64, 16])
        with self.assertRaises(ValueError):
            mod.parse_eh_fdes(img, (0x4000, True, 16))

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
        img = synthetic_elf(rela_dyn=(8, 8, 1), rela_plt=(7, 8))
        self.assertEqual(mod.rela_census(img), (3, 2, 2))
        with self.assertRaises(ValueError):
            mod.rela_census(b"\x7fELF" + b"\x00" * 60)

    def test_records_exact_json(self):
        rec = mod._read_records(
            b'{"packet": "x", "fde": {"bytes": 2228, "rets": 0},'
            b' "ret_at": null}')
        self.assertEqual(rec["fde"]["bytes"], 2228)
        for bad in (b'{"a": 1, "a": 2}', b'{"a": NaN}',
                    b'{"a": Infinity}', b'{"a": 2228.0}',
                    b'{"a": 1} trailing', b'[1, 2]', b'{"a": "\xff"}'):
            with self.assertRaises(ValueError):
                mod._read_records(bad)
        # Bool/float must not alias the recorded counts.
        for bad in (True, 2228.0, "2228"):
            with self.assertRaises(ValueError):
                mod._exact_int_field({"fde": {"bytes": bad}},
                                     ("fde", "bytes"), 2228)
        with self.assertRaises(ValueError):
            mod._exact_text_field({"packet": 1}, ("packet",), mod.SLUG)

    def test_manifest_entries(self):
        digest = "a" * 64
        text = (digest + "  README.md\n" + "b" * 64 +
                "  ../../../tools/node115_lu_bintableinit_caller_"
                "walk_4sites.py\n")
        entries = mod._manifest_entries(text, PACKET, ROOT)
        self.assertEqual(len(entries), 2)
        for bad in (digest + " *README.md\n",
                    digest.upper() + "  README.md\n",
                    digest + " README.md\n",
                    digest + "  README.md",          # no final newline
                    digest + "  README.md\n\n",
                    digest + "  README.md\n" + digest + "  README.md\n",
                    digest + "  ../../../../etc/passwd\n",
                    digest + "  /etc/passwd\n",
                    digest + "  MANIFEST.sha256\n",
                    ""):
            with self.assertRaises(ValueError):
                mod._manifest_entries(bad, PACKET, ROOT)

    def test_collect_ranges_and_skipped(self):
        out, skipped = [], []
        mod.collect_ranges(
            {"exhibits": [{"range": "0x1000..0x1100"},
                          {"start": "0x2000", "end": "0x2100"},
                          {"start": 0x3000, "end": 0x3100},
                          {"range": "0x1100..0x1000"},
                          {"range": " 0x1000..0x1100"},
                          {"name": "no-range"},
                          "not-a-record"],
             "cited": [{"range": "0x9000..0x9100"}],
             "fde": {"range": "0x9000..0x9100"}},
            out, mod.SKIP_KEYS, skipped)
        self.assertEqual(out, [(0x1000, 0x1100), (0x2000, 0x2100),
                               (0x3000, 0x3100)])
        self.assertEqual(len(skipped), 4)
        # Without a skipped sink, malformed records raise.
        with self.assertRaises(ValueError):
            mod.collect_ranges({"exhibits": [{"range": "junk"}]},
                               [], mod.SKIP_KEYS)
        for bad in ("0X1000..0X1100", "+0x1000..0x1100",
                    "0x1000 .. 0x1100", "0x1000..0x1000"):
            with self.assertRaises(ValueError):
                mod._recorded_range(bad)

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
        for bad in ("*%rax", "2000 <sym> extra", "0x2000", ""):
            with self.assertRaises(ValueError):
                mod._direct_target(bad, "call")

    def test_tables_and_scalars(self):
        mod._validate_tables()
        self.assertEqual(mod._range_pair(0x1000, 0x1100), (0x1000, 0x1100))
        for lo, hi in ((0x1100, 0x1000), (0x1000, 0x1000), (True, 0x1100),
                       (0x1000, float(0x1100))):
            with self.assertRaises(ValueError):
                mod._range_pair(lo, hi)
        self.assertEqual(mod._recorded_range("0x1000..0x1100"),
                         (0x1000, 0x1100))

    def test_packet_recomputes(self):
        with open(os.path.join(PACKET, "records.json"), "rb") as fh:
            rec = mod._read_records(fh.read())
        self.assertEqual(rec["packet"], mod.SLUG)
        mod._exact_int_field(rec, ("fde", "bytes"), 2228)
        mod._exact_int_field(rec, ("fde", "strict"), 469)
        mod._exact_int_field(rec, ("fde", "calls"), 23)
        mod._exact_int_field(rec, ("fde", "rets"), 0)
        own, own_skipped = [], []
        mod.collect_ranges(rec, own, mod.SKIP_KEYS, own_skipped)
        self.assertEqual(own_skipped, [])
        self.assertIn((mod.START, mod.END), own)
        with open(os.path.join(
                PACKET, "bintableinit_caller_walk_4sites.objdump.txt"),
                "rb") as fh:
            txt = mod._decode_text(fh.read(), "objdump exhibit")
        strict, strict_end = mod.strict_lines(txt)
        self.assertEqual((strict[0][0], strict_end, len(strict)),
                         (mod.START, mod.END, 469))
        calls = [(a, mod._direct_target(ops, "call"))
                 for a, mn, ops in strict if mn == "call"]
        self.assertEqual(len(calls), 23)
        self.assertEqual([a for a, t in calls if t == mod.BTI],
                         [s["site"] for s in mod.BTI_SITES])
        self.assertEqual([a for a, t in calls if t == mod.MISS],
                         mod.MISS_SITES)
        self.assertEqual([a for a, mn, _o in strict if mn == "ret"], [])
        self.assertEqual([a for a, mn, _o in strict if mn == "bsr"], [])
        by_addr = {a: (mn, ops) for a, mn, ops in strict}
        self.assertEqual(by_addr[mod.CANARY_STORE],
                         ("mov", "%rax,0x198(%rsp)"))
        self.assertIn((mod.STACK_CHK_SITE, mod.STACK_CHK_TARGET), calls)
        for row in mod.BTI_SITES:
            self.assertEqual(
                [a for a, mn, ops in strict
                 if mn == "je"
                 and mod._direct_target(ops, "je") == row["block"]],
                [row["je"]])
            prev = strict[[a for a, _m, _o in strict].index(row["je"]) - 1]
            self.assertEqual(prev[1:], ("test", "%rbp,%rbp"))
        with open(os.path.join(
                PACKET, "bintableinit_caller_walk_4sites.hex"), "rb") as fh:
            self.assertEqual(len(fh.read()), 2228)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-lu-bintableinit-caller-4sites-walk/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['../../../tests/test_node115_lu_bintableinit_caller_walk_4sites.py', '../../../tests/test_node115_lu_bintableinit_caller_walk_4sites_identity.py', '../../../tools/node115_lu_bintableinit_caller_walk_4sites.py', 'EVIDENCE.md', 'README.md', 'bintableinit_caller_walk_4sites.hex', 'bintableinit_caller_walk_4sites.objdump.txt', 'records.json'])
        with open(os.path.join(PACKET, "MANIFEST.sha256"), "rb") as fh:
            entries = mod._manifest_entries(
                mod._decode_text(fh.read(), "MANIFEST.sha256"),
                PACKET, ROOT)
        self.assertEqual(len(entries), mod.MANIFEST_ENTRIES)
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
