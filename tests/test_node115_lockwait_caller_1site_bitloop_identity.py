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

import node115_lockwait_caller_1site_bitloop as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lockwait-caller-1site-bitloop")
GOOD = " 6362190:\tf3 0f 1e fa          \tendbr64"


def packet_lines():
    return walk.strict_lines(
        (PACKET / "lockwait_caller_1site_bitloop.objdump.txt")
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
        self.assertEqual(len(raw), 20711)

    def test_strict_lines_packet_and_identity(self):
        lines = packet_lines()
        self.assertEqual(len(lines), 446)
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual((addrs[0], addrs[-1]), (0x6362190, 0x63628FC))
        self.assertEqual(walk.strict_lines(GOOD), [GOOD])
        # Headers and continuation byte lines are preserved spellings.
        self.assertEqual(walk.strict_lines(
            "Disassembly of section .text:\n" + GOOD
            + "\n 63621b2:\t00 \n"), [GOOD])
        for bad in (
                " 6362190:\tf3 0f 1e fa\tENDBR64",
                " 636219A:\tF3 0F 1E FA\tendbr64",
                " 6362190:\tzz zz\tendbr64",
                " 6362190:\tf\tendbr64",
                " 6362190x:\tf3\tendbr64",
                " 6362190:\tf3 endbr64",
                GOOD + "\n" + GOOD,
                GOOD + "\n 6362180:\t90\tnop",
                GOOD + "\r",
                " 6362190:\tf3\t",
                "garbage line"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.strict_lines(bad)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD.encode())

    def test_line_fields_dst_canon_identity(self):
        self.assertEqual(walk.addr_of(GOOD), 0x6362190)
        self.assertEqual(walk.mnemonic_of(GOOD), "endbr64")
        self.assertEqual(walk.operands_of(GOOD), "")
        lea = (" 63621b0:\t48 8d 0d 89 f9 3a 00 \tlea    "
               "0x3af989(%rip),%rcx        # 6711b40 <sym+0x1>")
        # The comment is annotation: operands strip it (this tool's
        # recorded spelling) and the destination is %rsi itself.
        self.assertEqual(walk.operands_of(lea), "0x3af989(%rip),%rcx")
        self.assertEqual(walk.dst_reg(lea), "%rcx")
        self.assertEqual(walk.canon(walk.dst_reg(lea)), "rcx")
        cmpb = " 63627ae:\t80 bc 24 97 00 00 00 \tcmpb   $0x0,0x97(%rsp)"
        self.assertIsNone(walk.dst_reg(cmpb))
        # Segment-prefixed nop padding in this window defines nothing.
        cs_nopw = (" 63624c6:\t66 2e 0f 1f 84 00 00 \t"
                   "cs nopw 0x0(%rax,%rax,1)")
        self.assertIsNone(walk.dst_reg(cs_nopw))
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
        self.assertEqual(walk.parse_int("0x6362190"), walk.START)
        self.assertEqual(walk.parse_int(16), 16)
        for bad in (True, 1.9, -5, "10", " 0x10 ", "+0x10", "0X10", "",
                    None, [], 1 << 70, "0xzz"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.parse_int(bad)
        self.assertEqual(walk.parse_range("0x6362190..0x6362901"),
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
        # Canonical JSON round-trip is the recorded spelling.
        self.assertEqual(
            json.dumps(rec, sort_keys=True,
                       ensure_ascii=False).encode(), raw)
        self.assertEqual(rec["census"]["strict"], 446)
        self.assertEqual(rec["census"]["calls"], 13)
        self.assertEqual(rec["survey"]["combined_pool"], 25)
        self.assertEqual(rec["survey"]["one_site_survivors"], 319)
        self.assertEqual(rec["survey"]["lu_miss_survivors"][-1],
                         "0x63e94a0")
        self.assertEqual(rec["sites"], {"bin_table_init": 0, "bsr": 0,
                                        "lock_wait": 1, "lu_miss": 0,
                                        "second_handler": 0})
        out, skipped = [], []
        walk.collect_ranges(rec, out, skipped)
        self.assertEqual(skipped, [])
        self.assertEqual(out, [(walk.START, walk.END)] * 2)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-lockwait-caller-1site-bitloop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['EVIDENCE.md', 'README.md', 'lockwait_caller_1site_bitloop.hex', 'lockwait_caller_1site_bitloop.objdump.txt', 'records.json'])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = walk._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        for digest, name in entries:
            self.assertEqual(
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                digest)
        hexb = (PACKET / "lockwait_caller_1site_bitloop.hex").read_bytes()
        self.assertEqual(len(hexb), 1905)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":446.0}', b'[1,2]', b'{"a":}',
                    b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._read_records(bad)
        self.assertEqual(walk._read_records(b'{"a":446}'), {"a": 446})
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
        self.assertEqual(len(calls), 13)
        self.assertEqual(
            [walk.addr_of(line) for line in calls],
            [0x6362284, 0x6362347, 0x63624EE, 0x6362778, 0x63627A9,
             0x6362838, 0x6362852, 0x636285F, 0x636286F, 0x6362890,
             0x63628A5, 0x63628BA, 0x63628FC])
        targets = Counter(
            int(re.search(r"\tcall\s+([0-9a-f]+)", line).group(1), 16)
            for line in calls)
        self.assertEqual(dict(targets), {
            0x63F17B0: 2, 0x63AC480: 1, 0x63F0960: 1, 0x63F0B70: 2,
            0x63C0340: 1, 0x63606D0: 1, 0x63BF680: 1, 0x63F0A70: 1,
            0x6360610: 1, 0x635F340: 1, 0x63F0D70: 1})
        self.assertEqual(targets[0x63BF680], 1)   # lock-wait helper
        self.assertEqual(targets[0x63D9700], 0)   # lu-miss handler
        self.assertEqual(targets[0x63D9880], 0)   # bin_table_init
        self.assertEqual(targets[0x634EBB0], 0)   # second handler
        plt_calls = [line for line in calls if "@plt" in line]
        self.assertEqual(len(plt_calls), 6)
        self.assertEqual(
            len({re.search(r"\tcall\s+([0-9a-f]+)", line).group(1)
                 for line in plt_calls}), 4)
        self.assertFalse(any("63f0960" in line and "@plt" in line
                             for line in calls))
        jumps = []
        for line in lines:
            m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|"
                          r"jno|js|jns|jp|jnp)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), int(m.group(2), 16)))
        self.assertEqual(len(jumps), 49)
        self.assertEqual(
            [(a, t) for a, t in jumps if not walk.START <= t < walk.END],
            [(0x63628F7, 0x6360ED0)])  # the one tail jump
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "bsr"], [])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"], [0x636282D])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "tzcnt"],
            [0x6362541, 0x636257A, 0x63625A3, 0x63625D1, 0x63625E6,
             0x6362609, 0x636263F])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "btc"],
            [0x6362549, 0x6362585, 0x63625AE, 0x63625DC, 0x63625EF,
             0x6362612, 0x636264A])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "endbr64"], [0x6362190])
        self.assertEqual(
            [walk.addr_of(line) for line in lines if "%fs:0x28" in line],
            [0x63621CE, 0x636280D, 0x63628CF])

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

        def reaching(reg):
            inn = {addr: set() for addr in ordered}
            out = {addr: set() for addr in ordered}
            inn[walk.START] = {("ENTRY",)}

            def is_def(item):
                return (isinstance(item, tuple)
                        or walk.canon(walk.dst_reg(by_addr[item])) == reg)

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
                        if walk.canon(walk.dst_reg(by_addr[addr])) == reg:
                            new_out.add(addr)
                    elif walk.canon(walk.dst_reg(by_addr[addr])) == reg:
                        new_out = {x for x in inn[addr] if not is_def(x)}
                        new_out.add(addr)
                    else:
                        new_out = set(inn[addr])
                    if new_out != out[addr]:
                        out[addr] = new_out
                        changed = True
            return inn

        # Lock-wait site: rdi is the current node (r13), every other
        # argument register is clobbered by the two trylock calls.
        site = 0x636286F
        self.assertEqual(reaching("rdi")[site], {0x636286C})
        self.assertEqual(reaching("r13")[site], {0x6362270, 0x636271A})
        self.assertEqual(reaching("r13")[0x6362298],
                         {0x6362270, 0x636271A})
        trylocks = {("CALL", 0x6362284), ("CALL", 0x636285F)}
        for reg in ("rsi", "rdx", "rcx", "r8", "r9", "rax", "r10"):
            self.assertEqual(reaching(reg)[site], trylocks, reg)
        self.assertEqual(reaching("rbx")[site], {0x6362253, 0x6362836})
        self.assertEqual(reaching("rbp")[site], {0x63621A0, 0x6362710})
        self.assertEqual(reaching("r14")[site],
                         {0x6362198, 0x63622CD, 0x6362689})
        self.assertEqual(reaching("r15")[site], {0x6362264, 0x6362715})
        # Exits: rax is the canary residue (0) at both; the tail jump
        # takes rdi=rbp, rcx=0, rdx=0.
        self.assertEqual(reaching("rax")[0x636282D], {0x636280D})
        self.assertEqual(reaching("rax")[0x63628F7], {0x63628CF})
        self.assertEqual(reaching("rdi")[0x63628F7], {0x63628EB})
        self.assertEqual(reaching("rcx")[0x63628F7], {0x63628E6})
        self.assertEqual(reaching("rdx")[0x63628F7], {0x63628E8})
        self.assertEqual(sorted(preds[0x636286C]),
                         [0x636228B, 0x6362866])
        self.assertEqual(sorted(preds[0x6362298]),
                         [0x6362291, 0x6362866, 0x6362879])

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
