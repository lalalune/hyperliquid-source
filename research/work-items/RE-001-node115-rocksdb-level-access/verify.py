"""Node #115 RocksDB level selection, signed strides and direct callers."""
import argparse
import collections
from hashlib import sha256
import itertools
import json
from pathlib import Path
import re
import runpy
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
from bole_rate115 import load_image
import downward_group_scan_115 as model

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BEFORE = "2ab4d62fb2f699eef4dd0e90ff30206e2ccc72c10c2487e3f336d96861c22610"
SCAN, LIMIT, GROUP, TOTAL = 0x5D52BB0, 0x5F6C740, 0x5F6C300, 0x5DA4DE0
REFIT = 0x5DECC70


def source_bodies(addrs):
    result = {}
    for name in ("rocksdb-snappy-source-link", "rocksdb-snappy-text-tail"):
        d = HERE.parent / ("RE-002-node115-" + name)
        report = json.loads((d / "linked-comparison.json").read_bytes())
        assert report["target_sha256"] == NODE
        raw = (d / "linked-code.bin").read_bytes()
        for r in report["records"]:
            a = r["start"]
            if a not in addrs:
                continue
            assert a not in result
            pos = r["offset"]
            assert pos >= 0, 'negative record offset'
            code = raw[pos:pos+r["end"]-a]
            assert sha256(code).hexdigest() == r["sha256"]
            result[a] = (r["builds"][0]["symbol"], code)
    d = HERE.parent / "RE-002-node115-vendor-census"
    census = json.loads((d / "census.json").read_bytes())
    assert census["target"]["sha256"] == NODE
    row, = (r for r in census["records"] if r["start"] == TOTAL)
    assert row["raw_equal"] and not row["relocations"] and TOTAL not in result
    pos = row["source_offset"]
    assert pos >= 0, 'negative record offset'
    code = (d / "bodies.bin").read_bytes()[pos:pos+row["end"]-TOTAL]
    assert sha256(code).hexdigest() == row["source_body_sha256"]
    result[TOTAL] = (row["symbol"], code)
    assert set(result) == addrs
    return result


def inspect_calls():
    im = load_image()
    assert sha256(im.blob).hexdigest() == NODE
    base, text = im.text_bytes()
    sites = {}
    counts = collections.Counter()
    for m in re.finditer(b"[\xe8\xe9]", text):
        i = m.start()
        if i+5 > len(text):
            break
        dst = base+i+5+struct.unpack_from("<i", text, i+1)[0]
        if dst in (SCAN, LIMIT, GROUP, TOTAL):
            addr = base+i
            sites[addr] = (im.fde(addr)[0], dst)
            counts[dst] += 1
    assert counts == {SCAN: 1, LIMIT: 11, GROUP: 4, TOTAL: 6}
    addrs = {a for a, _ in sites.values()} | set(counts)
    result = source_bodies(addrs)
    code = {}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for a, (symbol, raw) in sorted(result.items()):
        end = im.exact_fde(a)[1]
        assert raw == text[a-base:end-base]
        instructions = list(md.disasm(raw, a))
        assert sum(x.size for x in instructions) == len(raw)
        code.update((x.address, x.mnemonic + " " + x.op_str) for x in instructions)
        print(hex(a), hex(end), sha256(raw).hexdigest(), symbol)
    print(len(result), "existing FDEs", sum(len(raw) for _, raw in result.values()), "bytes")
    for addr, (caller, dst) in sites.items():
        op = "jmp" if addr == 0x5F6C316 else "call"
        assert code[addr] == f"{op} {dst:#x}"
        print(hex(caller), hex(addr), code[addr])
    assert sites[0x5DED3C7] == (REFIT, SCAN)
    assert sites[0x5D52C06] == (SCAN, LIMIT) and sites[0x5D52C15] == (SCAN, GROUP)
    assert sites[0x5F6C316] == (GROUP, TOTAL)
    # Distinguish the two integer arguments from the saved register and stack slot.
    expected = {
        0x5DECC92: "mov dword ptr [rbp - 0x7c4], ecx",
        0x5DECCA7: "cmp r8d, dword ptr [rdx + 0x650]",
        0x5DECCAE: "jl 0x5decd28",
        0x5DECD49: "mov r15d, r8d",
        0x5DECE4E: "movsxd rax, dword ptr [rbp - 0x7c4]",
        0x5DECE6F: "add rax, qword ptr [rcx + 0xad8]",
        0x5DECE7D: "je 0x5ded060",
        0x5DECE8A: "cmp byte ptr [rax + 0x1688], 0",
        0x5DECE91: "jne 0x5decfc8",
        0x5DECEBB: "test r15d, r15d",
        0x5DECEBE: "js 0x5ded3b0",
        0x5DED3B0: "mov ecx, dword ptr [rbp - 0x7c4]",
        0x5DED3CC: "mov r15d, eax",
        0x5DED3CF: "jmp 0x5decec4",
        0x5DECEC4: "mov r13d, dword ptr [rbp - 0x7c4]",
        0x5DECECB: "cmp r15d, r13d",
        0x5DECECE: "je 0x5ded088",
        0x5F6C744: "mov rax, qword ptr [rdi + 0x18]",
        0x5F6C748: "movsxd rsi, esi",
        0x5F6C74B: "mov rax, qword ptr [rax + rsi*8]",
        0x5F6C304: "mov rax, qword ptr [rdi + 0xa98]",
        0x5F6C30B: "movsxd rsi, esi",
        0x5F6C30E: "lea rdx, [rsi + rsi*2]",
        0x5F6C312: "lea rdi, [rax + rdx*8]",
        0x5D52C1D: "jb 0x5d52c47",
    }
    for site, instruction in expected.items():
        assert code[site] == instruction, (hex(site), code[site])
        print(hex(site), instruction)
    assert code[0x5DECCCF].endswith("]") and code[0x5DECCCF].startswith("lea rax, [rip ")
    literal = 0x5DECCD6 + struct.unpack_from("<i", text, 0x5DECCD2-base)[0]
    offset = im.offset(literal)
    assert im.blob[offset:offset+37] == b"Target level exceeds number of levels"
    print("target-level diagnostic", hex(literal))


def check_access(prior):
    # Compute displacements, then constrain them to supplied storage. The
    # original code can address memory absent from the fixture.
    def observed(f, data, i):
        try:
            return f(data, i)
        except IndexError:
            return None

    if prior:
        assert sha256(prior.read_bytes()).hexdigest() == BEFORE
        original = runpy.run_path(str(prior))
    for stride, f in ((8, model.index_leaf), (24, model.group_sum)):
        old_wrong = 0
        checked = 0
        for size in range(9):
            data = list(range(100, 100+size))
            if stride == 24:
                data = [{"pointers": [{"size_field": x}]} for x in data]
            for i, shift in itertools.product([-(1 << 31), *range(-10, 11), (1 << 31)-1],
                                              (-(1 << 32), 0, 1 << 32)):
                arg = i + shift
                delta = stride * i
                expected = 100 + i if 0 <= delta < stride * size else None
                assert observed(f, data, arg) == expected
                if prior:
                    old_wrong += observed(original[f.__name__], data, arg) != expected
                checked += 1
        print(f.__name__, checked, "bounded accesses verified")
        if prior:
            assert old_wrong == 108
            print("prior disagreements", old_wrong)

    # Find the highest blocker, independently of the model's descending loop.
    # A null file pointer still occupies a nonempty slot in a candidate.
    trials = 0
    for n in range(1, 6):
        for states in itertools.product(range(4), repeat=n-1):
            for size in (0, 1, 1 << 63, (1 << 64)-1):
                groups = [{"pointers": []}]
                limits = [0]
                for state in states:
                    groups.append({"pointers": [None] if state == 3 else []})
                    limits.append((0, 1, (1 << 64)-1, 0)[state])
                groups.append({"pointers": [{"size_field": size}, None, {"size_field": 1}]})
                stop = max((i for i in range(1, n) if states[i-1] == 3 or limits[i] < size),
                           default=0)
                assert model.downward_scan(n, groups, limits) == stop+1
                trials += 1
    print("scans verified", trials)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--prior", type=Path)
    args = parser.parse_args()
    inspect_calls()
    check_access(args.prior)
