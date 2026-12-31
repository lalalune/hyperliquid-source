import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import unittest
from collections import Counter


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_dump_6sites as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-6sites-dump")
GOOD = ' 63d4bbe:\tf3 0f 1e fa          \tendbr64'


def packet_lines():
    return walk.strict_lines(
        (PACKET / "bintableinit_caller_dump_6sites.objdump.txt")
        .read_text(encoding="utf-8"))


def synthetic_elf(eh=b"", extra_sections=()):
    """Minimal ELF64: null, .eh_frame (va 0x4000), .shstrtab."""
    shstr = b"\x00.eh_frame\x00.shstrtab\x00"
    eh_off = 64
    shstr_off = eh_off + len(eh)
    shoff = (shstr_off + len(shstr) + 7) & ~7
    data = bytearray(shoff + 64 * (3 + len(extra_sections)))
    data[:4] = b"\x7fELF"
    data[4:7] = bytes((2, 1, 1))
    struct.pack_into("<Q", data, 0x28, shoff)
    struct.pack_into("<HHH", data, 0x3A, 64, 3 + len(extra_sections), 2)
    data[eh_off:eh_off + len(eh)] = eh
    data[shstr_off:shstr_off + len(shstr)] = shstr
    headers = [
        (0, 0, 0, 0, 0, 0),
        (1, 1, 2, 0x4000, eh_off, len(eh)),
        (11, 3, 0, 0, shstr_off, len(shstr)),
    ] + list(extra_sections)
    for i, (nm, typ, flags, addr, off, size) in enumerate(headers):
        struct.pack_into("<IIQQQQIIQQ", data, shoff + i * 64,
                         nm, typ, flags, addr, off, size, 0, 0, 1, 0)
    return bytes(data)


def cie_fde(init=0x5000, rng=0x40):
    # CIE: version 1, aug "zR", code align 1, data align -8, ret reg 16,
    # aug data: R = pcrel|sdata4 (0x1b).  Then one FDE for init..init+rng.
    cie_body = b"\x01zR\x00\x01\x78\x10\x01\x1b"
    cie_body += b"\x00" * (-(8 + len(cie_body)) % 4)
    cie = struct.pack("<II", 4 + len(cie_body), 0) + cie_body
    fde_field_va = 0x4000 + len(cie) + 8
    fde_body = struct.pack("<iI", init - fde_field_va, rng)
    fde = struct.pack("<II", 4 + len(fde_body), len(cie) + 4) + fde_body
    return cie + fde


class IdentityTest(unittest.TestCase):
    def test_check_identity(self):
        before = len(walk.PASSES)
        walk.check("identity positive control", True)
        self.assertEqual(walk.PASSES[-1], "identity positive control")
        self.assertEqual(len(walk.PASSES), before + 1)
        for call in (
                lambda: walk.check(123, True),
                lambda: walk.check("x", "yes"),
                lambda: walk.check("x", 1),
                lambda: walk.check("x", False, 123),
                lambda: walk.check("", True),
                lambda: walk.check(" x ", True)):
            with self.assertRaises(ValueError):
                call()

    def test_strict_lines_packet_and_identity(self):
        lines = packet_lines()
        self.assertEqual(len(lines), 454)
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual((addrs[0], addrs[-1]), (0x63D4BBE, 0x63D5427))
        self.assertEqual(walk.strict_lines(GOOD), [GOOD])
        # Headers and continuation byte lines are preserved spellings.
        self.assertEqual(walk.strict_lines(
            "Disassembly of section .text:\n" + GOOD
            + "\n 63d4bc2:\t00 00 \n"), [GOOD])
        for bad in (
                " 63d4bbe:\tf3 0f 1e fa\tENDBR64",
                " 63D4BBE:\tf3 0f 1e fa\tendbr64",
                " 63d4bbe:\tzz zz\tendbr64",
                " 63d4bbe:\tf\tendbr64",
                " 63d4bbex:\tf3\tendbr64",
                " 63d4bbe:\tf3 endbr64",
                GOOD + "\n" + GOOD,
                GOOD + "\n 63d4ba0:\t90\tnop",
                GOOD + "\r",
                " 63d4bbe:\tf3\t",
                "garbage line"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.strict_lines(bad)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD.encode())

    def test_line_fields_identity(self):
        self.assertEqual(walk.addr_of(GOOD), 0x63D4BBE)
        self.assertEqual(walk.mnemonic_of(GOOD), "endbr64")
        self.assertEqual(walk.operands_of(GOOD), "")
        lea = (" 63d4bc2:\t41 57                \tpush   %r15")
        self.assertEqual(walk.operands_of(lea), "%r15")
        annotated = (" 63d4eed:\te8 8e 49 00 00       \tcall   "
                     "63d9880 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x691450>")
        # The symbol is annotation, not part of the last operand.
        self.assertEqual(walk.operands_of(annotated),
                         "63d9880 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x691450>")
        for bad in ("hello", "", "mov %rax,%rbx", None,
                    "-1:\t90\tnop", " 63D4BBE:\tf3\tendbr64"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.addr_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.mnemonic_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.operands_of(bad)

    def test_addr_pair_collect_identity(self):
        self.assertTrue(walk.is_addr(0x63D4BBE))
        self.assertTrue(walk.is_addr("0x63d4bbe"))
        for bad in (True, 1, 0x100000, -5, "0x123", "63d4bbe", " 0x63d4bbe ",
                    "", None, [], 1 << 70, "0xzz"):
            with self.subTest(bad=bad):
                self.assertFalse(walk.is_addr(bad))
        self.assertEqual(walk._pair("0x63d4bbe", "0x63d5428"),
                         (walk.FDE_START, walk.FDE_END))
        self.assertEqual(walk._pair(0x200000, 0x300000),
                         (0x200000, 0x300000))
        for bad in (("0x300000", "0x200000"), ("0x200000", "0x200000"),
                    (True, 0x300000), ("garbage", "0x300000"),
                    (0x200000, None)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._pair(*bad)
        skipped = []
        out = walk.collect_ranges(
            {"exhibits": [{"range": "0x63d4bbe..0x63d5428"},
                          {"range": "0x63d5428..0x63d4bbe"}],
             "window": {"start": "0x63d4bbe", "end": "0x63d5428"},
             "cited_not_claimed": ["0x63d9880..0x63d9a64"],
             "fde": {"start": "0x63d4bbe", "end": "0x63d5428"}},
            skipped=skipped)
        self.assertEqual(out, [(walk.FDE_START, walk.FDE_END,
                                "/exhibits/range"),
                               (walk.FDE_START, walk.FDE_END, "/window")])
        self.assertEqual(len(skipped), 1)
        # Without a skipped sink a malformed claimed range raises
        # instead of being silently dropped.
        for bad in ({"window": {"start": "garbage", "end": "0x63d5428"}},
                    {"x": "0x300000..0x200000"},
                    [True, 0x300000]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.collect_ranges(bad)
        cycle = {}
        cycle["self"] = cycle
        for call in (lambda: walk.collect_ranges(cycle),
                     lambda: walk.collect_ranges({}, path=123),
                     lambda: walk.collect_ranges({}, in_window="yes"),
                     lambda: walk.collect_ranges({}, skipped=())):
            with self.assertRaises(ValueError):
                call()

    def test_leb_read_enc_identity(self):
        self.assertEqual(walk.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(walk.sleb(b"\x7f", 0), (-1, 1))
        self.assertEqual(walk.sleb(b"\x78", 0), (-8, 1))
        self.assertEqual(walk.read_enc(b"\x01\x00\x00\x00", 0, 0x0B), (1, 4))
        self.assertEqual(walk.read_enc(b"\xff\xff\xff\xff", 0, 0x0B), (-1, 4))
        for call in (lambda: walk.uleb(b"\x80", 0),
                     lambda: walk.uleb(b"\x80\x00", 0),
                     lambda: walk.uleb(b"\x01", -1),
                     lambda: walk.uleb(b"\x01", True),
                     lambda: walk.uleb("ab", 0),
                     lambda: walk.uleb(b"\x80" * 10 + b"\x01", 0),
                     lambda: walk.sleb(b"\xff", 0),
                     lambda: walk.sleb(b"\xff" * 12 + b"\x7f", 0),
                     lambda: walk.sleb(b"\xff\x7f", 0),
                     lambda: walk.read_enc(b"\x01", 0, 0x04),
                     lambda: walk.read_enc(b"\x01" * 8, 0, 0x07),
                     lambda: walk.read_enc(b"\x01" * 8, 0, True),
                     lambda: walk.read_enc(b"\x01" * 8, -1, 0x04)):
            with self.assertRaises(ValueError):
                call()

    def test_elf_sections_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = walk.parse_sections(bytearray(data))  # preserved spelling
            self.assertIn(".text", secs)
            self.assertIn(".eh_frame", secs)
            # (addr, offset, size) shape is preserved.
            self.assertEqual(len(secs[".eh_frame"]), 3)
            for bad in ("x" * 100, b"\x7fELF", b"garbage", b"", None, 42):
                with self.assertRaises(ValueError):
                    walk.parse_sections(bad)
            for mutate in (
                    lambda b: b.__setitem__(6, 2),
                    lambda b: b.__setitem__(4, 1),
                    lambda b: struct.pack_into("<H", b, 62, 999),
                    lambda b: struct.pack_into("<Q", b, 40, 10)):
                changed = bytearray(data)
                mutate(changed)
                with self.assertRaises(ValueError):
                    walk.parse_sections(bytes(changed))
        secs = walk.parse_sections(synthetic_elf(cie_fde()))
        self.assertEqual(sorted(secs), ["", ".eh_frame", ".shstrtab"])
        # Duplicate section names are not one section.
        dup = synthetic_elf(cie_fde(), extra_sections=[(1, 1, 2, 0x5000, 64, 0)])
        with self.assertRaises(ValueError):
            walk.parse_sections(dup)

    def test_eh_frame_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = walk.parse_sections(data)
            fdes = walk.parse_fdes(data, secs)
            self.assertTrue(fdes)
            self.assertEqual(fdes, sorted(fdes))
            self.assertTrue(all(lo < hi for lo, hi in fdes))
        eh = cie_fde()
        data = synthetic_elf(eh)
        secs = walk.parse_sections(data)
        self.assertEqual(walk.parse_fdes(data, secs), [(0x5000, 0x5040)])
        data = synthetic_elf(eh + b"\x00" * 8)
        secs = walk.parse_sections(data)
        self.assertEqual(walk.parse_fdes(data, secs), [(0x5000, 0x5040)])
        bad_ehs = [
            eh + b"\x00\x00\x00\x00\x01",          # garbage after terminator
            eh[:-4],                                # truncated FDE
            cie_fde(rng=0),                         # empty FDE range
        ]
        # FDE pointing at an unknown CIE.
        orphan = bytearray(eh)
        cie_len = struct.unpack_from("<I", eh, 0)[0] + 4
        struct.pack_into("<I", orphan, cie_len + 4, 9999)
        bad_ehs.append(bytes(orphan))
        for bad in bad_ehs:
            data = synthetic_elf(bad)
            secs = walk.parse_sections(data)
            with self.assertRaises(ValueError):
                walk.parse_fdes(data, secs)
        for call in (lambda: walk.parse_fdes("x" * 100, {}),
                     lambda: walk.parse_fdes(b"\x00" * 64, None),
                     lambda: walk.parse_fdes(b"\x00" * 64, {}),
                     lambda: walk.parse_fdes(
                         b"\x00" * 64, {".eh_frame": ("x", 0, 16)}),
                     lambda: walk.parse_fdes(
                         b"\x00" * 64, {".eh_frame": (0x4000, 60, 16)}),
                     lambda: walk.parse_fdes(
                         b"\x01" * 64, {".eh_frame": (0x4000, 0, 16)})):
            with self.assertRaises(ValueError):
                call()

    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = walk._read_records(raw)
        # Canonical JSON round-trip is the recorded spelling
        # (compact separators, ensure_ascii=False, sorted keys, no
        # trailing newline).
        self.assertEqual(
            json.dumps(rec, separators=(",", ":"), sort_keys=True,
                       ensure_ascii=False).encode(), raw)
        self.assertEqual(len(raw), 4827)
        self.assertEqual(rec["fde"]["start"], "0x63d4bbe")
        self.assertEqual(rec["fde"]["end"], "0x63d5428")
        self.assertEqual(rec["fde"]["bytes"], 2154)
        self.assertEqual(rec["fde"]["strict"], 454)
        self.assertEqual(rec["fde"]["calls"], 69)
        self.assertEqual(rec["fde"]["rets"], 1)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63d4bbe..0x63d5428")
        self.assertEqual(rec["packet"],
                         "RE-001-node115-lu-bintableinit-caller-6sites-dump")
        skipped = []
        out = walk.collect_ranges(rec, skipped=skipped)
        # The exhibit range, plus the three two-site phase lists read
        # as [start, end] pairs; the gate_bytes pair is not a forward
        # claimed range and is counted as skipped, not dropped.
        self.assertEqual(out, [(walk.FDE_START, walk.FDE_END,
                                "/exhibits/range"),
                               (0x63D4EED, 0x63D4F2B,
                                "/phases/bin_table_init_sites"),
                               (0x63D50AF, 0x63D50E7,
                                "/phases/bin_table_init_sites"),
                               (0x63D5267, 0x63D529C,
                                "/phases/bin_table_init_sites")])
        self.assertEqual(skipped, [("/entry_gates/gate_bytes",
                                    "bad-range")])
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-lu-bintableinit-caller-6sites-dump/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node115_lu_bintableinit_caller_dump_6sites.py', '../../../tools/node115_lu_bintableinit_caller_dump_6sites.py', 'EVIDENCE.md', 'README.md', 'bintableinit_caller_dump_6sites.hex', 'bintableinit_caller_dump_6sites.objdump.txt', 'records.json'])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = walk._manifest_entries(man)
        self.assertEqual(len(entries), 7)
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        hexb = (PACKET / "bintableinit_caller_dump_6sites.hex").read_bytes()
        self.assertEqual(len(hexb), 2154)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":661.0}', b'[1,2]', b'{"a":}',
                    b'{"a":true}', b'{"a":null}', b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._read_records(bad)
        self.assertEqual(walk._read_records(b'{"a":661}'), {"a": 661})

    def test_manifest_reader_tamper(self):
        good = "a" * 64 + "  records.json\n"
        self.assertEqual(walk._manifest_entries(good),
                         [("a" * 64, "records.json")])
        sibling = ("a" * 64 + "  ../../../tools/"
                   "node115_lu_bintableinit_caller_dump_6sites.py\n")
        self.assertEqual(len(walk._manifest_entries(sibling)), 1)
        for bad in ("A" * 64 + "  records.json\n",
                    "a" * 64 + "  ../records.json\n",
                    "a" * 64 + "  ../../etc/passwd\n",
                    "a" * 64 + "  ../../../tools/../etc/passwd\n",
                    "a" * 64 + "  *records.json\n",
                    "a" * 64 + "  MANIFEST.sha256\n",
                    good + good,
                    "a" * 64 + " records.json\n",
                    "a" * 64 + "  records.json",
                    ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._manifest_entries(bad)

    def test_packet_census_recompute(self):
        lines = packet_lines()
        calls = [line for line in lines if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 69)
        targets = Counter()
        indirect = []
        for line in calls:
            m = re.search(r"\tcall\s+([0-9a-f]+)", line)
            if m:
                targets[int(m.group(1), 16)] += 1
            else:
                indirect.append(walk.addr_of(line))
        self.assertEqual(dict(targets),
                         {0x63D481A: 14, 0x63D9880: 6, 0x63D3DFE: 4,
                          0x63F0B70: 3, 0x63D3BD3: 3, 0x63D3D66: 3,
                          0x63D3D89: 3, 0x63D3DC8: 3, 0x63D3F0E: 3,
                          0x63D4048: 3, 0x63D4171: 3, 0x63D46B4: 2,
                          0x63BFB90: 2, 0x63D3CE2: 2, 0x63D3080: 2,
                          0x63F1B70: 1, 0x63F0AD0: 1, 0x63BF5B6: 1,
                          0x63F0BF0: 1, 0x636C4A0: 1, 0x63D3D27: 1,
                          0x63BFD50: 1, 0x63D7C40: 1, 0x63BF47C: 1,
                          0x63D46FB: 1, 0x636C620: 1, 0x63F0AB0: 1,
                          0x63F0D70: 1})
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9880\b", line)],
            walk.EXPECTED_SITES)
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9700\b", line)], [])
        self.assertEqual(
            len([line for line in calls
                 if re.search(r"\tcall\s+63d481a\b", line)]), 14)
        self.assertEqual(indirect, [])
        self.assertEqual(
            [walk.addr_of(line) for line in calls if "@plt>" in line],
            [0x63D4C1B, 0x63D4C3F, 0x63D4C5C, 0x63D4C69,
             0x63D4C8D, 0x63D53CA, 0x63D53DE, 0x63D5411])
        jumps = []
        for line in lines:
            m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|"
                          r"jno|js|jns|jp|jnp)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), int(m.group(2), 16)))
        self.assertEqual(len(jumps), 31)
        # Every recorded jump stays inside the FDE window.
        self.assertEqual(
            [(a, t) for a, t in jumps
             if not walk.FDE_START <= t < walk.FDE_END], [])
        self.assertEqual(len(set(t for _a, t in jumps)), 28)
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "bsr"], [])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "ret"], [0x63D5427])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "endbr64"],
                         [0x63D4BBE])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "push"],
                         [0x63D4BC2, 0x63D4BC4, 0x63D4BC6,
                          0x63D4BC8, 0x63D4BCA, 0x63D4BCB])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if "%fs:0x28" in l], [0x63D4BD3, 0x63D5406])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "cmpb"],
                         [0x63D4BEB, 0x63D4BF7, 0x63D4C44,
                          0x63D4C88, 0x63D5343, 0x63D53D1])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "lock"],
                         [0x63D4F69, 0x63D511A, 0x63D52CE])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "sete"],
                         [0x63D4E5D, 0x63D53F8])

    def test_packet_site_blocks_recompute(self):
        lines = packet_lines()
        index = {walk.addr_of(line): i for i, line in enumerate(lines)}
        # rbp == 0 branch shape: each bin_table_init site is preceded
        # by its rdi argument line, a test %rbp,%rbp, and exactly one
        # jne to the recorded rejoin.
        self.assertEqual(
            [(walk.mnemonic_of(lines[index[a] - 1]),
              walk.operands_of(lines[index[a] - 1]))
             for a in walk.EXPECTED_SITES],
            [("mov", "%r13,%rdi"), ("lea", "0x870(%rsp),%rdi"),
             ("lea", "0x3f0(%rsp),%rdi"), ("lea", "0x570(%rsp),%rdi"),
             ("mov", "%r13,%rdi"), ("mov", "0x8(%rsp),%rdi")])
        jumps = []
        for line in lines:
            m = re.search(r"\t(j\w+)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), m.group(1),
                              int(m.group(2), 16)))
        for site, rejoin in zip(walk.EXPECTED_SITES, walk.EXPECTED_REJOINS):
            jne = [(a, k) for a, k, t in jumps if t == rejoin]
            self.assertEqual(len(jne), 1)
            self.assertEqual(jne[0][1], "jne")
            test_line = lines[index[jne[0][0]] - 1]
            self.assertEqual(walk.mnemonic_of(test_line), "test")
            self.assertEqual(walk.operands_of(test_line), "%rbp,%rbp")
            self.assertLess(jne[0][0], site)
        self.assertEqual(
            [walk.addr_of(l) for l in lines
             if walk.mnemonic_of(l) == "sub"
             and walk.operands_of(l) == "%fs:0x28,%rdx"], [0x63D5406])
        self.assertEqual(
            [walk.addr_of(l) for l in lines
             if walk.mnemonic_of(l) == "mov"
             and walk.operands_of(l) == "%rax,0xa08(%rsp)"], [0x63D4BDC])

    def test_main_argv_tables_identity(self):
        walk._validate_tables()
        self.assertEqual(walk.main(["--bogus"]), 2)
        self.assertEqual(walk.main("x"), 2)


if __name__ == "__main__":
    unittest.main()
