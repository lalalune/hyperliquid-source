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

import node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-1site-4walk-resolveall-plainrsp")
GOOD = " 63afc66:\t49 89 cf             \tmov    %rcx,%r15"


def packet_lines():
    return walk.strict_lines(
        (PACKET / "bintableinit_caller_4walk_resolveall_plainrsp_1site.objdump.txt")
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
        self.assertEqual(len(raw), 17103)

    def test_strict_lines_packet_and_identity(self):
        lines = packet_lines()
        self.assertEqual(len(lines), 342)
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual((addrs[0], addrs[-1]), (0x63AFC60, 0x63B031F))
        self.assertEqual(walk.strict_lines(GOOD), [GOOD])
        # Headers and continuation byte lines are preserved spellings.
        self.assertEqual(walk.strict_lines(
            "Disassembly of section .text:\n" + GOOD
            + "\n 63afc92:\t00 00 \n"), [GOOD])
        for bad in (
                " 63afc66:\t49 89 cf\tMOV %rcx,%r15",
                " 63AFC66:\t49 89 cf\tmov %rcx,%r15",
                " 63afc66:\tzz zz\tmov %rcx,%r15",
                " 63afc66:\tf\tmov %rcx,%r15",
                " 63afc66x:\t49\tmov %rcx,%r15",
                " 63afc66:\t49 mov %rcx,%r15",
                GOOD + "\n" + GOOD,
                GOOD + "\n 63afc60:\t90\tnop",
                GOOD + "\r",
                " 63afc66:\t49\t",
                "garbage line"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.strict_lines(bad)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD.encode())

    def test_line_fields_identity(self):
        self.assertEqual(walk.addr_of(GOOD), 0x63AFC66)
        self.assertEqual(walk.mnemonic_of(GOOD), "mov")
        self.assertEqual(walk.operands_of(GOOD), "%rcx,%r15")
        lea = " 63c3300:\t48 8d 35 f9 e6 14 00 \tlea    0x14e6f9(%rip),%rsi        # 6511a00 <__register_atfork@plt+0x11fe70>"
        # The comment is annotation, not part of the last operand
        # (the old reader returned it glued to %rsi).
        self.assertEqual(walk.operands_of(lea), "0x14e6f9(%rip),%rsi")
        for bad in ("hello", "", "mov %rax,%rbx", None,
                    "-1:\t90\tnop", " 63AFC66:\t49 89 cf\tmov %rcx,%r15"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.addr_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.mnemonic_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.operands_of(bad)

    def test_parse_int_range_collect_identity(self):
        self.assertEqual(walk.parse_int("0x63afc60"), walk.START)
        self.assertEqual(walk.parse_int(16), 16)
        for bad in (True, 1.9, -5, "10", " 0x10 ", "+0x10", "0X10", "",
                    None, [], 1 << 70, "0xzz"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.parse_int(bad)
        self.assertEqual(walk.parse_range("0x63afc60..0x63b0324"),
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
            fdes = walk.parse_eh_frame(Path(path).read_bytes())
            self.assertTrue(fdes)
            self.assertEqual(fdes, sorted(fdes))
            self.assertTrue(all(lo < hi for lo, hi in fdes))
        self.assertEqual(walk.parse_eh_frame(synthetic_elf(cie_fde())),
                         [(0x5000, 0x5040)])
        self.assertEqual(
            walk.parse_eh_frame(synthetic_elf(cie_fde() + b"\x00" * 8)),
            [(0x5000, 0x5040)])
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
        # (indent=1, insertion order, one trailing newline).
        self.assertEqual(json.dumps(rec, indent=1).encode() + b"\n", raw)
        self.assertEqual(rec["census"]["strict"], 342)
        self.assertEqual(rec["census"]["calls_total"], 6)
        self.assertEqual(rec["census"]["lu_miss"], 4)
        self.assertEqual(rec["census"]["bin_table_init"], 1)
        self.assertEqual(rec["census"]["bsr"], 0)
        self.assertEqual(rec["census"]["jumps"], 55)
        self.assertEqual(rec["census"]["jumps_outside_window"], 0)
        self.assertEqual(len(rec["survey"]["candidates"]), 17)
        self.assertEqual(
            [c["start"] for c in rec["survey"]["candidates"]
             if "EXCLUDED" in c["status"]], ["0x63adf40"])
        self.assertEqual(rec["window"]["bytes"], 1732)
        out, skipped = [], []
        walk.collect_ranges(rec, out, skipped)
        self.assertEqual(skipped, [])
        self.assertEqual(out, [(walk.START, walk.END)])
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-lu-bintableinit-caller-1site-4walk-resolveall-plainrsp/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['EVIDENCE.md', 'README.md', 'bintableinit_caller_4walk_resolveall_plainrsp_1site.hex', 'bintableinit_caller_4walk_resolveall_plainrsp_1site.objdump.txt', 'records.json'])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = walk._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        for digest, name in entries:
            self.assertEqual(
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                digest)
        hexb = (PACKET / "bintableinit_caller_4walk_resolveall_plainrsp_1site.hex").read_bytes()
        self.assertEqual(len(hexb), 1732)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":76.0}', b'[1,2]', b'{"a":}',
                    b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._read_records(bad)
        self.assertEqual(walk._read_records(b'{"a":76}'), {"a": 76})
        # This packet records one bool fact (frame endbr64,
        # preserved) and no null facts; null does not alias it.
        self.assertEqual(walk._read_records(b'{"a":true}'), {"a": True})
        with self.assertRaises(ValueError):
            walk._read_records(b'{"a":null}')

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
                         {0x63D9880: 1, 0x63D9700: 4, 0x63F0D70: 1})
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9880\b", line)],
            [0x63AFE1E])  # the single bin_table_init site
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9700\b", line)],
            [0x63B0162, 0x63B01F2, 0x63B0282, 0x63B0315])  # lu-miss x4
        self.assertEqual(indirect, [])
        self.assertEqual(
            [walk.addr_of(line) for line in calls if "@plt>" in line],
            [0x63B031F])  # __stack_chk_fail only
        jumps = []
        for line in lines:
            m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|"
                          r"jno|js|jns|jp|jnp)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), int(m.group(2), 16)))
        self.assertEqual(len(jumps), 55)
        self.assertEqual(
            [(a, t) for a, t in jumps if not walk.START <= t < walk.END],
            [])  # jump closure: none outside the window
        self.assertEqual(len(set(t for _a, t in jumps)), 31)
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "bsr"], [])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"], [0x63AFE10])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "endbr64"], [0x63AFC60])
        self.assertEqual(
            [walk.addr_of(line) for line in lines if "%fs:0x28" in line],
            [0x63AFC8B, 0x63AFDF0])  # canary load + check
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "lock"], [])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "cmpb"], [])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "sete"], [])

    def test_packet_scan_extract_recompute(self):
        lines = packet_lines()
        by_addr = {walk.addr_of(line): line for line in lines}
        # Four 8-slot scans: all compares are cmp; reversed-operand
        # slots are scan A none, B none, C slots 3/4, D slot 6.
        scans = [
            ([0x63AFE30, 0x63AFF46, 0x63B00E1, 0x63B00F4,
              0x63B0107, 0x63B011A, 0x63B012D, 0x63B013A], "%rdi,", []),
            ([0x63AFE70, 0x63B007E, 0x63B0292, 0x63B02A5,
              0x63B02B8, 0x63B02CB, 0x63B02DE, 0x63B02EB], "%rcx,", []),
            ([0x63AFEB8, 0x63B0015, 0x63B0201, 0x63B0213,
              0x63B0225, 0x63B0237, 0x63B0249, 0x63B0256], "%r15,",
             [0x63B0213, 0x63B0225]),
            ([0x63AFF00, 0x63AFFAE, 0x63B0172, 0x63B0185,
              0x63B0198, 0x63B01AB, 0x63B01BE, 0x63B01CB], "%r11,",
             [0x63B01BE]),
        ]
        for slots, prefix, reversed_slots in scans:
            self.assertEqual([walk.mnemonic_of(by_addr[a]) for a in slots],
                             ["cmp"] * 8)
            self.assertEqual(
                [a for a in slots
                 if walk.operands_of(by_addr[a]).startswith(prefix)],
                reversed_slots)
            self.assertTrue(
                walk.operands_of(by_addr[slots[7]]).startswith("0x170(%rbx),"))
        # Entry shape: rsi in callee-saved r14, table base lea in rbx.
        self.assertEqual(walk.operands_of(by_addr[0x63AFC6B]), "%rsi,%r14")
        self.assertEqual(walk.operands_of(by_addr[0x63AFC7D]),
                         "0x1b0(%rdi),%rbx")
        self.assertEqual(walk.operands_of(by_addr[0x63AFC84]),
                         "$0x198,%rsp")
        # Four lu-miss blocks: r9d=0, r8d=1, rdx scan table (rbx),
        # rsi entry r14, rdi context r13 on every site.
        for xor_at, mov_at, rdx_at, rsi_at, rdi_at in (
                (0x63B0150, 0x63B0153, 0x63B0159, 0x63B015C, 0x63B015F),
                (0x63B01E0, 0x63B01E3, 0x63B01E9, 0x63B01EC, 0x63B01EF),
                (0x63B0270, 0x63B0273, 0x63B0279, 0x63B027C, 0x63B027F),
                (0x63B0300, 0x63B0303, 0x63B030C, 0x63B030F, 0x63B0312)):
            self.assertEqual(walk.operands_of(by_addr[xor_at]), "%r9d,%r9d")
            self.assertEqual(walk.operands_of(by_addr[mov_at]), "$0x1,%r8d")
            self.assertEqual(walk.operands_of(by_addr[rdx_at]), "%rbx,%rdx")
            self.assertEqual(walk.operands_of(by_addr[rsi_at]), "%r14,%rsi")
            self.assertEqual(walk.operands_of(by_addr[rdi_at]), "%r13,%rdi")
        self.assertEqual(walk.operands_of(by_addr[0x63B0159]), "%rbx,%rdx")
        self.assertEqual(walk.operands_of(by_addr[0x63B0309]), "%r11,%rcx")

    def test_main_argv_tables_cache_identity(self):
        walk._validate_tables()
        self.assertEqual(walk.main(["--bogus"]), 2)
        self.assertEqual(walk.main("x"), 2)
        fingerprint = [["research/x/records.json", 10]]
        good = {"fingerprint": fingerprint,
                "priors": [[0x1000, 0x2000]], "pskipped": []}
        self.assertEqual(walk._cache_entries(good, fingerprint),
                         ([(0x1000, 0x2000)], []))
        for bad in (dict(good, priors=[[0x2000, 0x1000]]),
                    dict(good, priors=[[True, 0x2000]]),
                    dict(good, priors=[[0x1000, 0x2000, 3]]),
                    dict(good, extra=1),
                    dict(good, fingerprint=[])):
            self.assertIsNone(walk._cache_entries(bad, fingerprint))


if __name__ == "__main__":
    unittest.main()
