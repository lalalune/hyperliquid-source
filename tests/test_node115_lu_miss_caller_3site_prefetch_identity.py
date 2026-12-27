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

import node115_lu_miss_caller_3site_prefetch as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-miss-caller-3site-prefetch")
GOOD = " 63e94a0:\t48 85 d2             \ttest   %rdx,%rdx"


def packet_lines():
    return walk.strict_lines(
        (PACKET / "lu_miss_caller_3site_prefetch.objdump.txt")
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
        self.assertEqual(len(raw), 10282)

    def test_strict_lines_packet_and_identity(self):
        lines = packet_lines()
        self.assertEqual(len(lines), 396)
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual((addrs[0], addrs[-1]), (0x63E94A0, 0x63E9BED))
        self.assertEqual(walk.strict_lines(GOOD), [GOOD])
        # Headers and continuation byte lines are preserved spellings.
        self.assertEqual(walk.strict_lines(
            "Disassembly of section .text:\n" + GOOD
            + "\n 63e94c5:\t00 \n"), [GOOD])
        for bad in (
                " 63e94a0:\t48 85 d2\tTEST   %rdx,%rdx",
                " 63E94A0:\t48 85 D2\ttest   %rdx,%rdx",
                " 63e94a0:\tzz zz\ttest   %rdx,%rdx",
                " 63e94a0:\t4\ttest   %rdx,%rdx",
                " 63e94a0x:\t48\ttest   %rdx,%rdx",
                " 63e94a0:\t48 test   %rdx,%rdx",
                GOOD + "\n" + GOOD,
                GOOD + "\n 63e9490:\t90\tnop",
                GOOD + "\r",
                " 63e94a0:\t48\t",
                "garbage line"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.strict_lines(bad)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD.encode())

    def test_line_fields_dst_canon_identity(self):
        self.assertEqual(walk.addr_of(GOOD), 0x63E94A0)
        self.assertEqual(walk.mnemonic_of(GOOD), "test")
        self.assertEqual(walk.operands_of(GOOD), "%rdx,%rdx")
        lea = (" 63e9b56:\t48 8d 35 a3 7e 12 00 \tlea    "
               "0x127ea3(%rip),%rsi        # 6511a00 <sym+0x1>")
        # The comment is annotation: operands strip it (this tool's
        # recorded spelling) and the destination is %rsi itself.
        self.assertEqual(walk.operands_of(lea), "0x127ea3(%rip),%rsi")
        self.assertEqual(walk.dst_reg(lea), "%rsi")
        self.assertEqual(walk.canon(walk.dst_reg(lea)), "rsi")
        cmpb = " 63e94a0:\t64 80 3c 38 00       \tcmpb   $0x0,%fs:0x330(%rax)"
        self.assertIsNone(walk.dst_reg(cmpb))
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
        self.assertEqual(walk.parse_int("0x63e94a0"), walk.START)
        self.assertEqual(walk.parse_int(16), 16)
        for bad in (True, 1.9, -5, "10", " 0x10 ", "+0x10", "0X10", "",
                    None, [], 1 << 70, "0xzz"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.parse_int(bad)
        self.assertEqual(walk.parse_range("0x63e94a0..0x63e9bf2"),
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
            json.dumps(rec, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode(), raw)
        self.assertEqual(rec["census"]["strict"], 396)
        self.assertEqual(rec["census"]["calls"], 3)
        self.assertEqual(rec["survey"]["combined_pool"], 25)
        self.assertEqual(rec["survey"]["survivors"][15], "0x63e94a0")
        out, skipped = [], []
        walk.collect_ranges(rec, out, skipped)
        self.assertEqual(skipped, [])
        self.assertEqual(out, [(walk.START, walk.END)] * 2)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-lu-miss-caller-3site-prefetch/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['EVIDENCE.md', 'README.md', 'lu_miss_caller_3site_prefetch.hex', 'lu_miss_caller_3site_prefetch.objdump.txt', 'records.json'])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = walk._manifest_entries(man)
        self.assertEqual(len(entries), 5)
        for digest, name in entries:
            self.assertEqual(
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                digest)
        hexb = (PACKET / "lu_miss_caller_3site_prefetch.hex").read_bytes()
        self.assertEqual(len(hexb), 1874)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":396.0}', b'[1,2]', b'{"a":}',
                    b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._read_records(bad)
        self.assertEqual(walk._read_records(b'{"a":396}'), {"a": 396})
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
        by_addr = {walk.addr_of(line): line for line in lines}
        calls = [line for line in lines if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 3)
        self.assertEqual([walk.addr_of(line) for line in calls],
                         [0x63E9B6C, 0x63E9BAC, 0x63E9BE8])
        targets = Counter(
            int(re.search(r"\tcall\s+([0-9a-f]+)", line).group(1), 16)
            for line in calls)
        self.assertEqual(dict(targets), {0x63D9700: 3})  # all lu-miss
        self.assertEqual(targets[0x63D9880], 0)   # bin_table_init
        self.assertEqual(targets[0x634EBB0], 0)   # second handler
        jumps = []
        for line in lines:
            m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|"
                          r"jno|js|jns|jp|jnp)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), int(m.group(2), 16)))
        self.assertEqual(len(jumps), 55)
        self.assertTrue(all(walk.START <= t < walk.END for _a, t in jumps))
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "bsr"], [])
        self.assertEqual(
            [walk.addr_of(line) for line in lines
             if walk.mnemonic_of(line) == "ret"],
            [0x63E96B1, 0x63E97A6])
        # 24 slot compares: 21 reversed-operand, 3 normal (slot 7 each).
        slot_cmps = {
            0x63E9761: "%r8,%rsi", 0x63E9882: "%r13,%rsi",
            0x63E998F: "%r8,%rsi", 0x63E9A1B: "%r9,%rsi",
            0x63E9A2B: "%r8,%rsi", 0x63E9AD5: "%r13,%rsi",
            0x63E9AE5: "%r8,%rsi", 0x63E9B84: "0x320(%rbp),%rsi",
            0x63E9715: "%rdi,%rdx", 0x63E9805: "%r10,%rdx",
            0x63E996F: "%rdi,%rdx", 0x63E99DC: "%rsi,%rdx",
            0x63E99EC: "%rdi,%rdx", 0x63E9A96: "%r10,%rdx",
            0x63E9AA6: "%rdi,%rdx", 0x63E9B49: "0x320(%rbp),%rdx",
            0x63E97AE: "%r9,%r11", 0x63E98FE: "%r10,%r11",
            0x63E99AE: "%r9,%r11", 0x63E9A58: "%r13,%r11",
            0x63E9A68: "%r9,%r11", 0x63E9B12: "%rax,%r11",
            0x63E9B22: "%r9,%r11", 0x63E9BC5: "0x320(%rbp),%r11",
        }
        for addr, ops in slot_cmps.items():
            self.assertEqual(walk.mnemonic_of(by_addr[addr]), "cmp")
            self.assertEqual(walk.operands_of(by_addr[addr]), ops)
        self.assertEqual(
            sorted(a for a, ops in slot_cmps.items()
                   if ops.startswith("0x320")),
            [0x63E9B49, 0x63E9B84, 0x63E9BC5])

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

        rcx = reaching("rcx")
        self.assertEqual(rcx[0x63E9B6C], {0x63E9531})
        self.assertEqual(rcx[0x63E9BAC], {0x63E94E4})
        self.assertEqual(rcx[0x63E9BE8], {0x63E96B6})
        rsi = reaching("rsi")
        self.assertEqual(rsi[0x63E9B6C], {0x63E9B56})
        self.assertEqual(rsi[0x63E9BAC], {0x63E9B91})
        self.assertEqual(rsi[0x63E9BE8], {0x63E9BD2})
        rax = reaching("rax")
        self.assertEqual(rax[0x63E96B1],
                         {("CALL", 0x63E9B6C), ("CALL", 0x63E9BE8),
                          0x63E954C, 0x63E95FF, 0x63E96EF, 0x63E97ED,
                          0x63E994B})
        self.assertEqual(rax[0x63E97A6], {("ENTRY",)})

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
