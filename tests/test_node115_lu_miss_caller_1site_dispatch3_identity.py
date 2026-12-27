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

import node115_lu_miss_caller_1site_dispatch3 as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-1site-dispatch3")
GOOD = " 63577f6:\t49 89 fb             \tmov    %rdi,%r11"


def packet_lines():
    return walk.strict_lines(
        (PACKET / "lu_miss_caller_1site_dispatch3.objdump.txt")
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
        self.assertEqual(len(raw), 13581)

    def test_strict_lines_packet_and_identity(self):
        lines = packet_lines()
        self.assertEqual(len(lines), 2679)
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual((addrs[0], addrs[-1]), (0x63577F0, 0x635A781))
        self.assertEqual(walk.strict_lines(GOOD), [GOOD])
        # Headers and continuation byte lines are preserved spellings.
        self.assertEqual(walk.strict_lines(
            "Disassembly of section .text:\n" + GOOD
            + "\n 6357800:\t00 00 \n"), [GOOD])
        for bad in (
                " 63577f6:\t49 89 fb\tMOV %rdi,%r11",
                " 63577F6:\t49 89 fb\tmov %rdi,%r11",
                " 63577f6:\tzz zz\tmov %rdi,%r11",
                " 63577f6:\tf\tmov %rdi,%r11",
                " 63577f6x:\t49\tmov %rdi,%r11",
                " 63577f6:\t49 mov %rdi,%r11",
                GOOD + "\n" + GOOD,
                GOOD + "\n 63577f0:\t90\tnop",
                GOOD + "\r",
                " 63577f6:\t49\t",
                "garbage line"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.strict_lines(bad)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD.encode())

    def test_line_fields_dst_canon_identity(self):
        self.assertEqual(walk.addr_of(GOOD), 0x63577F6)
        self.assertEqual(walk.mnemonic_of(GOOD), "mov")
        self.assertEqual(walk.operands_of(GOOD), "%rdi,%r11")
        lea = (" 635a6b0:\t48 8d 35 49 73 1b 00 \tlea    "
               "0x1b7349(%rip),%rsi        # 6511a00 <sym+0x1>")
        # The comment is annotation, not part of the destination: operands
        # strip it and the destination is %rsi itself (the old reader
        # returned it glued to %rsi).
        self.assertEqual(walk.operands_of(lea), "0x1b7349(%rip),%rsi")
        self.assertEqual(walk.dst_reg(lea), "%rsi")
        self.assertEqual(walk.canon(walk.dst_reg(lea)), "rsi")
        cmpb = " 401000:\t80 3b 00             \tcmpb   $0x0,(%rbx)"
        self.assertIsNone(walk.dst_reg(cmpb))
        cmpq = " 401010:\t49 83 7f 10 00       \tcmpq   $0x0,0x10(%r15)"
        self.assertIsNone(walk.dst_reg(cmpq))
        # This window records four cmpw compares; a word compare
        # defines nothing either (the old no-destination set lacked
        # cmpb/cmpq/cmpw alike).
        cmpw = " 401018:\t66 83 3b 00          \tcmpw   $0x0,(%rbx)"
        self.assertIsNone(walk.dst_reg(cmpw))
        # This window records no lock lines; the frontier's recorded
        # lock spellings define their memory destination, not a GPR,
        # and a "# target" comment is not part of the destination.
        lock_sub = (" 401020:\tf0 49 29 68 38       \t"
                    "lock sub %rbp,0x38(%r8)")
        self.assertEqual(walk.dst_reg(lock_sub), "0x38(%r8)")
        self.assertIsNone(walk.canon(walk.dst_reg(lock_sub)))
        lock_addq = (" 401028:\tf0 48 83 05 cf 6d 1b \t"
                     "lock addq $0x1,0x1b6dcf(%rip)        "
                     "# 6511740 <sym+0x1>")
        self.assertEqual(walk.dst_reg(lock_addq), "0x1b6dcf(%rip)")
        self.assertIsNone(walk.canon(walk.dst_reg(lock_addq)))
        for bad_lock in (" 401000:\tf0 90\tlock nop",
                         " 401000:\tf0 39 d8\tlock cmp %rbx,%rax"):
            with self.subTest(bad=bad_lock), self.assertRaises(ValueError):
                walk.dst_reg(bad_lock)
        with self.assertRaises(ValueError):
            walk.dst_reg(" 401000:\t2e 90\tcs mov %rax,%rbx")
        self.assertEqual(
            walk.dst_reg(" 1:\t90\tmov %rax,%rbx".replace(" 1:", " 401000:")),
            "%rbx")
        for bad in ("hello", "", "mov %rax,%rbx", None,
                    " 401000:\t90\tmov %rax,",
                    " 401000:\t90\tMOV %rax,%rbx"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.dst_reg(bad)
        self.assertEqual(walk.canon("%r8d"), "r8")
        self.assertEqual(walk.canon("rax"), "rax")  # bare spelling kept
        self.assertEqual(walk.canon("%spl"), "rsp")
        self.assertIsNone(walk.canon("%xmm0"))
        self.assertIsNone(walk.canon(None))
        self.assertIsNone(walk.canon("0x18(%rsp)"))
        for bad in ("%r16", "%r99d", "%%rax", "%RAX", " rax ", "", 123,
                    "%r08"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.canon(bad)

    def test_parse_int_range_collect_identity(self):
        self.assertEqual(walk.parse_int("0x63577f0"), walk.START)
        self.assertEqual(walk.parse_int(16), 16)
        for bad in (True, 1.9, -5, "10", " 0x10 ", "+0x10", "0X10", "",
                    None, [], 1 << 70, "0xzz"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.parse_int(bad)
        self.assertEqual(walk.parse_range("0x63577f0..0x635a786"),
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
        self.assertEqual(rec["census"]["strict"], 2679)
        self.assertEqual(rec["census"]["calls"], 132)
        self.assertEqual(rec["survey"]["combined_pool"], 25)
        self.assertEqual(rec["survey"]["lu_miss_survivors"], 16)
        self.assertEqual(rec["survey"]["survivors"][3], "0x63577f0")
        self.assertEqual(rec["sites"]["bin_table_init"], 0)
        self.assertEqual(rec["sites"]["lock_wait"], 0)
        self.assertEqual(rec["sites"]["lu_miss"], 1)
        self.assertEqual(rec["sites"]["second_handler"], 10)
        self.assertEqual(len(rec["sites"]["bsr"]), 12)
        out, skipped = [], []
        walk.collect_ranges(rec, out, skipped)
        self.assertEqual(skipped, [])
        self.assertEqual(out, [(walk.START, walk.END)] * 2)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-lu-miss-caller-1site-dispatch3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['EVIDENCE.md', 'README.md', 'lu_miss_caller_1site_dispatch3.hex', 'lu_miss_caller_1site_dispatch3.objdump.txt', 'records.json'])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = walk._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        for digest, name in entries:
            self.assertEqual(
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                digest)
        hexb = (PACKET / "lu_miss_caller_1site_dispatch3.hex").read_bytes()
        self.assertEqual(len(hexb), 12182)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":76.0}', b'[1,2]', b'{"a":}',
                    b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._read_records(bad)
        self.assertEqual(walk._read_records(b'{"a":76}'), {"a": 76})
        # Bool/null facts are recorded spellings in this packet.
        self.assertEqual(walk._read_records(b'{"a":true,"b":null}'),
                         {"a": True, "b": None})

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
        self.assertEqual(len(calls), 132)
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9700\b", line)],
            [0x635A6CD])
        targets = Counter()
        indirect = []
        for line in calls:
            m = re.search(r"\tcall\s+([0-9a-f]+)", line)
            if m:
                targets[int(m.group(1), 16)] += 1
            else:
                indirect.append(walk.addr_of(line))
        self.assertEqual(dict(targets), {
            0x63495B0: 1, 0x634EBB0: 10, 0x634F0B0: 1, 0x634F8E0: 2,
            0x6352FC0: 2, 0x6353610: 10, 0x6360ED0: 2, 0x6362F90: 2,
            0x6364400: 2, 0x6364410: 2, 0x6364420: 2, 0x6364880: 13,
            0x6365150: 8, 0x63B7240: 1, 0x63BD2C0: 8, 0x63BE540: 2,
            0x63BF5B6: 2, 0x63C2E80: 2, 0x63C2F00: 2, 0x63C3780: 2,
            0x63C3890: 2, 0x63C3B00: 2, 0x63D9700: 1, 0x63E9C40: 4,
            0x63E9CD0: 12, 0x63EC4C0: 2, 0x63ED8B0: 8, 0x63EDF10: 4,
            0x63EEC80: 2, 0x63EF8E0: 1, 0x63F0A90: 11, 0x63F0AD0: 1,
            0x63F0BF0: 2, 0x63F0D70: 1, 0x63F1AD0: 2})
        self.assertEqual(targets[0x63D9700], 1)    # lu-miss handler
        self.assertEqual(targets[0x63BF680], 0)    # lock-wait helper
        self.assertEqual(targets[0x63D9880], 0)    # bin_table_init
        self.assertEqual(targets[0x634EBB0], 10)   # second handler
        self.assertEqual(indirect, [0x6358E7E])    # GOT 0x64ffb38
        plt_calls = [walk.addr_of(line) for line in calls
                     if "@plt>" in line]
        self.assertEqual(plt_calls, [0x63582E8, 0x635850C, 0x63586D1,
                                     0x6358711, 0x635898F, 0x6358EDE,
                                     0x635909B, 0x63590D5, 0x635950A,
                                     0x635960A, 0x6359954, 0x6359ADB,
                                     0x6359AFF, 0x635A096, 0x635A48F,
                                     0x635A4AE, 0x635A61C])
        jumps = []
        for line in lines:
            m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|"
                          r"jno|js|jns|jp|jnp)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), int(m.group(2), 16)))
        self.assertEqual(len(jumps), 495)
        self.assertEqual(
            [(a, t) for a, t in jumps if not walk.START <= t < walk.END],
            [])  # jump closure: no outside targets
        self.assertEqual(len(set(t for _a, t in jumps)), 292)
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "bsr"],
            [0x6358022, 0x635824B, 0x63582A0, 0x6358558, 0x6358BC1,
             0x6359362, 0x63594B0, 0x6359598, 0x63599F4, 0x635A1D5,
             0x635A2A4, 0x635A57F])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"], [0x6357E19])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "endbr64"], [0x63577F0])
        self.assertEqual(
            [walk.addr_of(line) for line in lines if "%fs:0x28" in line],
            [0x635780B, 0x6357DF6])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "lock"], [])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "cmpw"],
            [0x63583CE, 0x6358656, 0x6358C50, 0x63592E9])

    def test_packet_reaching_defs_recompute(self):
        lines = packet_lines()
        by_addr = {walk.addr_of(line): line for line in lines}
        ordered = sorted(by_addr)
        succ = {}
        for idx, addr in enumerate(ordered):
            line = by_addr[addr]
            mnemonic = walk.mnemonic_of(line)
            out = set()
            jump = re.search(r"\s([0-9a-f]{6,})\s*<", line)
            target = int(jump.group(1), 16) if jump else None
            call = re.search(r"\tcall\s+([0-9a-f]+)", line)
            call_target = int(call.group(1), 16) if call else None
            if mnemonic == "ret":
                pass
            elif mnemonic == "call" and call_target in (0x63F0D70, 0x63F0BF0):
                pass
            elif mnemonic == "jmp":
                if target is not None and walk.START <= target < walk.END:
                    out.add(target)
            elif mnemonic.startswith("j"):
                if target is not None and walk.START <= target < walk.END:
                    out.add(target)
                if idx + 1 < len(ordered):
                    out.add(ordered[idx + 1])
            elif idx + 1 < len(ordered):
                out.add(ordered[idx + 1])
            succ[addr] = out
        preds = {addr: set() for addr in ordered}
        for addr, outs in succ.items():
            for target in outs:
                preds[target].add(addr)
        caller_saved = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9",
                        "r10", "r11"}
        subregs = {"eax": "rax", "ecx": "rcx", "edx": "rdx",
                   "esi": "rsi", "edi": "rdi", "ebp": "rbp",
                   "esp": "rsp", "ebx": "rbx"}

        def dst_canon(line):
            op = walk.dst_reg(line)
            if op is not None:
                op = op.split(" #", 1)[0].strip()
            if op is None or not op.startswith("%"):
                return None
            base = op[1:]
            if base in subregs:
                return subregs[base]
            m = re.match(r"r(\d+)[dwb]?\Z", base)
            if m:
                return "r" + m.group(1)
            return base

        def reaching(reg):
            inn = {addr: set() for addr in ordered}
            out = {addr: set() for addr in ordered}
            inn[walk.START] = {("ENTRY",)}

            def is_def(item):
                return (isinstance(item, tuple)
                        or dst_canon(by_addr[item]) == reg)

            changed = True
            while changed:
                changed = False
                for addr in ordered:
                    new_in = set()
                    for pred in preds[addr]:
                        new_in |= out[pred]
                    if addr == walk.START:
                        new_in.add(("ENTRY",))
                    if new_in != inn[addr]:
                        inn[addr] = new_in
                        changed = True
                    mnemonic = walk.mnemonic_of(by_addr[addr])
                    if mnemonic == "call" and reg in caller_saved:
                        new_out = {("CALL", addr)}
                    elif mnemonic.startswith("cmov"):
                        new_out = set(inn[addr])
                        if dst_canon(by_addr[addr]) == reg:
                            new_out.add(addr)
                    elif dst_canon(by_addr[addr]) == reg:
                        new_out = {x for x in inn[addr] if not is_def(x)}
                        new_out.add(addr)
                    else:
                        new_out = set(inn[addr])
                    if new_out != out[addr]:
                        out[addr] = new_out
                        changed = True
            return inn

        # The single lu-miss site at 0x635a6cd: every argument
        # register has exactly one reaching def in the miss block
        # (rsi lea .bss 0x6511a00, r9d xor 0, rcx mov %r12 walk key,
        # rdi mov %rbx context, rdx lea 0x1b0(%rbx) walk table,
        # r8d mov 1).
        site = 0x635A6CD
        expect = {"rsi": 0x635A6B0, "r9": 0x635A6B7, "rcx": 0x635A6BA,
                  "rdi": 0x635A6BD, "rdx": 0x635A6C0, "r8": 0x635A6C7}
        for reg, want in expect.items():
            self.assertEqual(reaching(reg)[site], {want}, reg)
        # Exit rax has ONE reaching def at 0x6357e0c (rax = r12 at
        # ret, as recorded); r12 itself reaches the ret only from
        # its pop restore at 0x6357e11.
        self.assertEqual(reaching("rax")[0x6357E19], {0x6357E0C})
        self.assertEqual(reaching("r12")[0x6357E19], {0x6357E11})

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
