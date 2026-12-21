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

import node115_lu_bintableinit_caller_lookup_10rsp_2sites as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-2sites-lookup-10rsp")
GOOD = ' 63d61a0:	41 57                	push   %r15'


def packet_lines():
    return walk.strict_lines(
        (PACKET / "bintableinit_caller_lookup_10rsp_2sites.objdump.txt")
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
    def test_check_read_toff_identity(self):
        before = (walk.PASS, walk.FAIL)
        walk.check("identity positive control", True)
        self.assertEqual(walk.PASS, before[0] + 1)
        for call in (
                lambda: walk.check(123, True),
                lambda: walk.check("x", "yes"),
                lambda: walk.check("x", 1),
                lambda: walk.check("x", False, 123),
                lambda: walk.check("", True),
                lambda: walk.read(123),
                lambda: walk.read(""),
                lambda: walk.read(b"packet/records.json"),
                lambda: walk.read("/nonexistent/x"),
                lambda: walk.read(str(PACKET)),
                lambda: walk.toff(True),
                lambda: walk.toff(-1),
                lambda: walk.toff(0),
                lambda: walk.toff(0xFFF),
                lambda: walk.toff(1 << 70),
                lambda: walk.toff("0x1000"),
                lambda: walk.toff(4096.0)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(walk.toff(walk.START), walk.START - 0x1000)
        raw = walk.read(PACKET / "records.json")  # Path spelling kept
        self.assertEqual(len(raw), 5246)

    def test_strict_lines_packet_and_identity(self):
        lines = packet_lines()
        self.assertEqual(len(lines), 199)
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual((addrs[0], addrs[-1]), (0x63D61A0, 0x63D6570))
        self.assertEqual(walk.strict_lines(GOOD), [GOOD])
        # Headers and continuation byte lines are preserved spellings.
        self.assertEqual(walk.strict_lines(
            "Disassembly of section .text:\n" + GOOD
            + "\n 63d61c3:\t00 00 \n"), [GOOD])
        for bad in (
                " 63d61a0:\t49 89 cf\tMOV %rcx,%r15",
                " 63D61A5:\t49 89 cf\tmov %rcx,%r15",
                " 63d61a0:\tzz zz\tmov %rcx,%r15",
                " 63d61a0:\tf\tmov %rcx,%r15",
                " 63d61a0x:\t49\tmov %rcx,%r15",
                " 63d61a0:\t49 mov %rcx,%r15",
                GOOD + "\n" + GOOD,
                GOOD + "\n 63d6190:\t90\tnop",
                GOOD + "\r",
                " 63d61a0:\t49\t",
                "garbage line"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.strict_lines(bad)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD.encode())

    def test_line_fields_identity(self):
        self.assertEqual(walk.addr_of(GOOD), 0x63D61A0)
        self.assertEqual(walk.mnemonic_of(GOOD), "push")
        self.assertEqual(walk.operands_of(GOOD), "%r15")
        lea = " 63c3300:\t48 8d 35 f9 e6 14 00 \tlea    0x14e6f9(%rip),%rsi        # 6511a00 <__register_atfork@plt+0x11fe70>"
        # The comment is annotation, not part of the last operand
        # (the old reader returned it glued to %rsi).
        self.assertEqual(walk.operands_of(lea), "0x14e6f9(%rip),%rsi")
        for bad in ("hello", "", "mov %rax,%rbx", None,
                    "-1:\t90\tnop", " 63D61A5:\t49 89 cf\tmov %rcx,%r15"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.addr_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.mnemonic_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.operands_of(bad)

    def test_parse_int_range_collect_identity(self):
        self.assertEqual(walk.parse_int("0x63d61a0"), walk.START)
        self.assertEqual(walk.parse_int(16), 16)
        for bad in (True, 1.9, -5, "10", " 0x10 ", "+0x10", "0X10", "",
                    None, [], 1 << 70, "0xzz"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.parse_int(bad)
        self.assertEqual(walk.parse_range("0x63d61a0..0x63d6575"),
                         (walk.START, walk.END))
        # Prior-corpus spellings are preserved, annotation validated.
        self.assertEqual(walk.parse_range(" 0x10 .. 0x20 (16 bytes) "),
                         (16, 32))
        self.assertEqual(walk.parse_range([16, "0x20"]), (16, 32))
        for bad in ("0x20..0x10", "0x10..0x10", "0x10..0x20 (15 bytes)",
                    (16, 32), [True, 32], "16..32", "0x10...0x20",
                    None, 123, [16], [16, 32, 48]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.parse_range(bad)
        out, skipped = [], []
        walk.collect_ranges(
            {"exhibits": [{"range": "0x10..0x20"},
                          {"range": "0x20..0x10"}, "junk",
                          {"start": True, "end": 32}],
             "census": {"exhibits": [{"range": "0x30..0x40"}]}},
            out, skipped)
        self.assertEqual(out, [(16, 32)])
        self.assertEqual(len(skipped), 3)
        cycle = {}
        cycle["self"] = cycle
        for call in (lambda: walk.collect_ranges(cycle, [], []),
                     lambda: walk.collect_ranges({}, (), []),
                     lambda: walk.collect_ranges(({"exhibits": []},), [], [])):
            with self.assertRaises(ValueError):
                call()

    def test_leb_identity(self):
        self.assertEqual(walk.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(walk.sleb(b"\x7f", 0), (-1, 1))
        self.assertEqual(walk.sleb(b"\x78", 0), (-8, 1))
        for call in (lambda: walk.uleb(b"\x80", 0),
                     lambda: walk.uleb(b"\x01", -1),
                     lambda: walk.uleb(b"\x01", True),
                     lambda: walk.uleb("ab", 0),
                     lambda: walk.uleb(b"\x80" * 10 + b"\x01", 0),
                     lambda: walk.uleb(b"\x81\x80\x80\x00", 0),
                     lambda: walk.sleb(b"\xff", 0),
                     lambda: walk.sleb(b"\xff" * 12 + b"\x7f", 0),
                     lambda: walk.sleb(b"\xff\x7f", 0)):
            with self.assertRaises(ValueError):
                call()

    def test_elf_sections_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = walk.sections(bytearray(data))  # preserved spelling
            self.assertIn(".text", secs)
            self.assertIn(".eh_frame", secs)
            for bad in ("x" * 100, b"\x7fELF", None, 42):
                with self.assertRaises(ValueError):
                    walk.sections(bad)
            for mutate in (
                    lambda b: b.__setitem__(6, 2),
                    lambda b: b.__setitem__(4, 1),
                    lambda b: struct.pack_into("<H", b, 62, 999),
                    lambda b: struct.pack_into("<Q", b, 40, 10)):
                changed = bytearray(data)
                mutate(changed)
                with self.assertRaises(ValueError):
                    walk.sections(bytes(changed))
        secs = walk.sections(synthetic_elf(cie_fde()))
        self.assertEqual(sorted(secs), ["", ".eh_frame", ".shstrtab"])
        # Duplicate section names are not one section.
        dup = synthetic_elf(cie_fde(), extra_sections=[(1, 1, 2, 0x5000, 64, 0)])
        with self.assertRaises(ValueError):
            walk.sections(dup)

    def test_eh_frame_identity(self):
        for path in ("/bin/ls", sys.executable):
            fdes, text = walk.parse_eh_frame(Path(path).read_bytes())
            self.assertTrue(fdes)
            self.assertEqual(fdes, sorted(fdes))
            self.assertTrue(all(lo < hi for lo, hi in fdes))
            # The .text section rides along as its validated tuple.
            self.assertIsInstance(text, tuple)
            self.assertEqual(len(text), 6)
        # Synthetic ELF has no .text: None, as before.
        self.assertEqual(walk.parse_eh_frame(synthetic_elf(cie_fde())),
                         ([(0x5000, 0x5040)], None))
        self.assertEqual(
            walk.parse_eh_frame(synthetic_elf(cie_fde() + b"\x00" * 8)),
            ([(0x5000, 0x5040)], None))
        eh = cie_fde()
        bad_ehs = [
            eh + b"\x00\x00\x00\x00\x01",          # garbage after terminator
            eh[:-4],                                # truncated FDE
            eh + eh[len(eh) // 2:],                 # duplicate/garbled tail
            cie_fde(rng=0),                         # empty FDE range
        ]
        # FDE pointing at an unknown CIE.
        orphan = bytearray(eh)
        cie_len = struct.unpack_from("<I", eh, 0)[0] + 4
        struct.pack_into("<I", orphan, cie_len + 4, 9999)
        bad_ehs.append(bytes(orphan))
        for bad in bad_ehs:
            with self.assertRaises(ValueError):
                walk.parse_eh_frame(synthetic_elf(bad))
        with self.assertRaises(ValueError):
            walk.parse_eh_frame("x" * 100)

    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = walk._read_records(raw)
        # Canonical JSON round-trip is the recorded spelling
        # (compact separators, ensure_ascii=False, no trailing
        # newline).
        self.assertEqual(
            json.dumps(rec, separators=(",", ":"),
                       ensure_ascii=False).encode(), raw)
        self.assertEqual(rec["window"]["bytes"], 981)
        self.assertEqual(rec["window"]["strict"], 199)
        self.assertEqual(rec["exhibits"][0]["strict"], 199)
        self.assertEqual(rec["exhibits"][0]["calls_total"], 6)
        self.assertEqual(rec["exhibits"][0]["bsr"], 0)
        self.assertEqual(rec["exhibits"][0]["ret"], 1)
        self.assertEqual(rec["exhibits"][0]["lock_add"], 1)
        self.assertEqual(rec["census"]["raw_e8_total"], 108)
        self.assertEqual(rec["census"]["this_fde_raw"], 2)
        out, skipped = [], []
        walk.collect_ranges(rec, out, skipped)
        self.assertEqual(skipped, [])
        self.assertEqual(out, [(walk.START, walk.END)])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = walk._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        for digest, name in entries:
            self.assertEqual(
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                digest)
        hexb = (PACKET / "bintableinit_caller_lookup_10rsp_2sites.hex").read_bytes()
        self.assertEqual(len(hexb), 981)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":76.0}', b'[1,2]', b'{"a":}',
                    b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._read_records(bad)
        self.assertEqual(walk._read_records(b'{"a":76}'), {"a": 76})
        # This packet records no bool or null facts; neither
        # spelling aliases a recorded fact.
        for bad in (b'{"a":true}', b'{"a":null}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._read_records(bad)

    def test_manifest_reader_tamper(self):
        good = "a" * 64 + "  records.json\n"
        self.assertEqual(walk._manifest_entries(good),
                         [("a" * 64, "records.json")])
        for bad in ("A" * 64 + "  records.json\n",
                    "a" * 64 + "  ../records.json\n",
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
        self.assertEqual(len(calls), 6)
        targets = Counter()
        indirect = []
        for line in calls:
            m = re.search(r"\tcall\s+([0-9a-f]+)", line)
            if m:
                targets[int(m.group(1), 16)] += 1
            else:
                indirect.append(walk.addr_of(line))
        self.assertEqual(dict(targets),
                         {0x6364880: 1, 0x63D9880: 2,
                          0x63D9700: 2, 0x63F0D70: 1})
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9880\b", line)],
            [0x63D62E0, 0x63D6345])
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9700\b", line)],
            [0x63D64C9, 0x63D6566])
        self.assertEqual(indirect, [])
        self.assertEqual(
            [walk.addr_of(line) for line in calls if "@plt>" in line],
            [0x63D6570])
        jumps = []
        for line in lines:
            m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|"
                          r"jno|js|jns|jp|jnp)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), int(m.group(2), 16)))
        self.assertEqual(len(jumps), 32)
        # No jump leaves the window (no tail-jump exit).
        self.assertEqual(
            [(a, t) for a, t in jumps if not walk.START <= t < walk.END],
            [])
        self.assertEqual(len(set(t for _a, t in jumps)), 20)
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "bsr"], [])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "ret"], [0x63D62D0])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "endbr64"], [])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "push"],
                         [0x63D61A0, 0x63D61AA, 0x63D61AC,
                          0x63D61AE, 0x63D61B0, 0x63D61B4])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if "%fs:0x28" in l],
                         [0x63D61C3, 0x63D62AD])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "lock"], [0x63D62A0])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "cmpb"], [])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "sete"], [])

    def test_packet_scan_extract_recompute(self):
        lines = packet_lines()
        by_addr = {walk.addr_of(line): line for line in lines}
        # Scan 1 (rsi context table) then scan 2 (rdx table):
        # 16 slot compares, all cmp against the key %r15.
        slots = [0x63D62F0, 0x63D63A3, 0x63D6441, 0x63D6453,
                 0x63D6465, 0x63D6477, 0x63D6489, 0x63D6496,
                 0x63D6358, 0x63D63F2, 0x63D64D9, 0x63D64EC,
                 0x63D64FF, 0x63D6512, 0x63D6525, 0x63D6532]
        self.assertEqual([walk.mnemonic_of(by_addr[a]) for a in slots],
                         ["cmp"] * 16)
        # Reversed-operand compares: scan-1 slot 6 (0x160),
        # scan-2 slots 2 (0x120) and 3 (0x130).
        self.assertEqual(
            [walk.operands_of(by_addr[a]) for a in slots],
            ["0x100(%rsi),%r15", "0x110(%rsi),%r15",
             "0x120(%rsi),%r15", "0x130(%rsi),%r15",
             "0x140(%rsi),%r15", "0x150(%rsi),%r15",
             "%r15,0x160(%rsi)", "0x170(%rsi),%r15",
             "0x100(%rdx),%r15", "0x110(%rdx),%r15",
             "%r15,0x120(%rdx)", "%r15,0x130(%rdx)",
             "0x140(%rdx),%r15", "0x150(%rdx),%r15",
             "0x160(%rdx),%r15", "0x170(%rdx),%r15"])
        self.assertEqual(walk.operands_of(by_addr[0x63D61CC]),
                         "%rax,0x198(%rsp)")
        self.assertEqual(
            [walk.addr_of(l) for l in lines if "65096c0" in l],
            [0x63D61BC])
        self.assertEqual(
            [l for l in lines if "6511780" in l], [])
        self.assertEqual(
            [l for l in lines if "6713606" in l], [])
        self.assertEqual(
            [walk.addr_of(l) for l in lines if "6727a00" in l],
            [0x63D6241])
        self.assertEqual(
            [walk.addr_of(l) for l in lines if "67277c0" in l],
            [0x63D61DA])
        self.assertEqual(walk.operands_of(by_addr[0x63D61DA]),
                         "0x3515df(%rip),%rax")
        self.assertEqual(walk.operands_of(by_addr[0x63D6241]),
                         "0x3517b8(%rip),%rsi")
        self.assertEqual(walk.operands_of(by_addr[0x63D61BC]),
                         "0x1334fd(%rip),%r13")
        self.assertEqual(walk.operands_of(by_addr[0x63D61C3]),
                         "%fs:0x28,%rax")
        self.assertEqual(walk.operands_of(by_addr[0x63D62AD]),
                         "%fs:0x28,%rax")
        self.assertEqual(walk.operands_of(by_addr[0x63D62A0]),
                         "add %r14,0x38(%r13)")
        # Key-helper argument setup.
        self.assertEqual(walk.operands_of(by_addr[0x63D61A2]),
                         "%r8d,%r8d")
        self.assertEqual(walk.operands_of(by_addr[0x63D61A5]),
                         "$0x48,%edx")
        # Site blocks: stack argument blocks for bin_table_init.
        self.assertEqual(walk.operands_of(by_addr[0x63D62D8]),
                         "0x10(%rsp),%r12")
        self.assertEqual(walk.operands_of(by_addr[0x63D62DD]),
                         "%r12,%rdi")
        self.assertTrue(
            walk.operands_of(by_addr[0x63D62E0]).startswith("63d9880"))
        self.assertEqual(walk.operands_of(by_addr[0x63D62E5]),
                         "%r12,%rsi")
        self.assertTrue(
            walk.operands_of(by_addr[0x63D6200]).startswith("63d62d8"))
        self.assertEqual(walk.operands_of(by_addr[0x63D6338]),
                         "0x10(%rsp),%rdx")
        self.assertEqual(walk.operands_of(by_addr[0x63D633D]),
                         "%rdx,%rdi")
        self.assertTrue(
            walk.operands_of(by_addr[0x63D6345]).startswith("63d9880"))
        self.assertEqual(walk.operands_of(by_addr[0x63D634A]),
                         "0x8(%rsp),%rdx")
        self.assertTrue(
            walk.operands_of(by_addr[0x63D625A]).startswith("63d6338"))
        # lu-miss lea 0x6511a00 blocks.
        self.assertEqual(
            [walk.addr_of(l) for l in lines if "6511a00" in l],
            [0x63D64B3, 0x63D6550])
        self.assertEqual(walk.operands_of(by_addr[0x63D64B3]),
                         "0x13b546(%rip),%rsi")
        self.assertEqual(walk.operands_of(by_addr[0x63D6550]),
                         "0x13b4a9(%rip),%rsi")

    def test_main_argv_tables_identity(self):
        walk._validate_tables()
        self.assertEqual(walk.main(["--bogus"]), 2)
        self.assertEqual(walk.main("x"), 2)

if __name__ == "__main__":
    unittest.main()
