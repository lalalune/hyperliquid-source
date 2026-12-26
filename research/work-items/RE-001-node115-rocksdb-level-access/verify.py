"""Node #115 RocksDB level selection, signed strides and direct callers."""

EXPECTED_COMPARISON_EXACT = ['0x5d52bb0 0x5d52c6f dc96178004262e8661f44f2696ee423c3322cdc55a9b65f47a79b684044fb1ee _ZN7rocksdb6DBImpl28FindMinimumEmptyLevelFittingEPNS_16ColumnFamilyDataERKNS_16MutableCFOptionsEi', '0x5d9dd80 0x5d9e6b2 e463c480a9af0d2b59af8c4b384a5e94b0f37b4063780138c2106a5fdc22b04d _ZN7rocksdb16CompactionPicker16SetupOtherInputsERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEERKNS_16MutableCFOptionsEPNS_18VersionStorageInfoEPNS_20CompactionInputFilesESF_Piib', '0x5da4de0 0x5da4e1e 841c43c567c9e01e838b81206b5e0315b1f0cce0d1b795aa8423e76333d31d9c _ZN7rocksdb13TotalFileSizeERKSt6vectorIPNS_12FileMetaDataESaIS2_EE', '0x5da7720 0x5da79f7 a04c23a4812799e1d58fdaa77a70ad99cb4dc43ba4a9e3b66334de2957a5ad74 _ZNK7rocksdb10Compaction13IsTrivialMoveEv', '0x5dc03b0 0x5dc23c2 9e04fc8ae7e6cd00ea56e0b89cd8c24539c9256ecb6b2a3101cf9c505b63f7dd _ZN7rocksdb21LevelCompactionPicker14PickCompactionERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEERKNS_16MutableCFOptionsERKNS_16MutableDBOptionsEPNS_18VersionStorageInfoEPNS_9LogBufferE', '0x5decc70 0x5dedffa f90b537b0bacede432885536e1dec872e67493bf96f8b63a4a20cab07ffe8594 _ZN7rocksdb6DBImpl10ReFitLevelEPNS_16ColumnFamilyDataEii', '0x5eecbb0 0x5eecd7e 8d20ada0587d135f0684f25191440a863662876938038f9fa37703d135865205 _ZN7rocksdb13InternalStats16HandleLevelStatsEPNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEENS_5SliceE', '0x5ef1fa0 0x5ef2831 4b9193b0d9a2c204b7f0d7097af313b1a53daa284b59116b76f58b1efb5e72e0 _ZN7rocksdb13InternalStats14DumpCFMapStatsEPKNS_18VersionStorageInfoEPSt3mapIiS4_INS_13LevelStatTypeEdSt4lessIS5_ESaISt4pairIKS5_dEEES6_IiESaIS8_IKiSC_EEEPNS0_15CompactionStatsE', '0x5f6c300 0x5f6c31b 06a367f4d51c04d886ccbdf8449f0f1c93ae291450eb42f0d9e7f9369c5881ed _ZNK7rocksdb18VersionStorageInfo13NumLevelBytesEi', '0x5f6c740 0x5f6c750 469c9f59b6e4c54116edfeed28594ef91d60a87110d490d3e30ab43e8849ab3d _ZNK7rocksdb18VersionStorageInfo16MaxBytesForLevelEi', '0x5f6c750 0x5f6cb28 ed6b7257f0907b00826494f93102208068d310d5b3b1955a10007dee3fd73d46 _ZN7rocksdb18VersionStorageInfo29EstimateCompactionBytesNeededERKNS_16MutableCFOptionsE', '0x5f7e420 0x5f7edd7 9d9350ddc0432f64355acec10a0efde06992a9eca61d0f01a0b9415561968451 _ZN7rocksdb18VersionStorageInfo22ComputeCompactionScoreERKNS_16ImmutableOptionsERKNS_16MutableCFOptionsE', '12 existing FDEs 22715 bytes', '0x5d52bb0 0x5d52c06 call 0x5f6c740', '0x5d52bb0 0x5d52c15 call 0x5f6c300', '0x5d9dd80 0x5d9df02 call 0x5da4de0', '0x5d9dd80 0x5d9df19 call 0x5da4de0', '0x5d9dd80 0x5d9e015 call 0x5da4de0', '0x5d9dd80 0x5d9e482 call 0x5da4de0', '0x5da7720 0x5da788a call 0x5da4de0', '0x5dc03b0 0x5dc1201 call 0x5f6c740', '0x5dc03b0 0x5dc1ef0 call 0x5f6c740', '0x5dc03b0 0x5dc2114 call 0x5f6c740', '0x5decc70 0x5ded3c7 call 0x5d52bb0', '0x5eecbb0 0x5eeccf5 call 0x5f6c300', '0x5ef1fa0 0x5ef22a2 call 0x5f6c300', '0x5ef1fa0 0x5ef2374 call 0x5f6c300', '0x5f6c300 0x5f6c316 jmp 0x5da4de0', '0x5f6c750 0x5f6c88e call 0x5f6c740', '0x5f7e420 0x5f7e739 call 0x5f6c740', '0x5f7e420 0x5f7e764 call 0x5f6c740', '0x5f7e420 0x5f7e78c call 0x5f6c740', '0x5f7e420 0x5f7e7a0 call 0x5f6c740', '0x5f7e420 0x5f7e9ad call 0x5f6c740', '0x5f7e420 0x5f7eb12 call 0x5f6c740', '0x5decc92 mov dword ptr [rbp - 0x7c4], ecx', '0x5decca7 cmp r8d, dword ptr [rdx + 0x650]', '0x5deccae jl 0x5decd28', '0x5decd49 mov r15d, r8d', '0x5dece4e movsxd rax, dword ptr [rbp - 0x7c4]', '0x5dece6f add rax, qword ptr [rcx + 0xad8]', '0x5dece7d je 0x5ded060', '0x5dece8a cmp byte ptr [rax + 0x1688], 0', '0x5dece91 jne 0x5decfc8', '0x5decebb test r15d, r15d', '0x5decebe js 0x5ded3b0', '0x5ded3b0 mov ecx, dword ptr [rbp - 0x7c4]', '0x5ded3cc mov r15d, eax', '0x5ded3cf jmp 0x5decec4', '0x5decec4 mov r13d, dword ptr [rbp - 0x7c4]', '0x5dececb cmp r15d, r13d', '0x5decece je 0x5ded088', '0x5f6c744 mov rax, qword ptr [rdi + 0x18]', '0x5f6c748 movsxd rsi, esi', '0x5f6c74b mov rax, qword ptr [rax + rsi*8]', '0x5f6c304 mov rax, qword ptr [rdi + 0xa98]', '0x5f6c30b movsxd rsi, esi', '0x5f6c30e lea rdx, [rsi + rsi*2]', '0x5f6c312 lea rdi, [rax + rdx*8]', '0x5d52c1d jb 0x5d52c47', 'target-level diagnostic 0x959740', 'index_leaf 621 bounded accesses verified', 'prior disagreements 108', 'group_sum 621 bounded accesses verified', 'prior disagreements 108', 'scans verified 1364']

def comparison_exact_mismatch(value):
    return None if list(value) == EXPECTED_COMPARISON_EXACT else 'comparison.log'

EXPECTED_OFFLINE_EXACT = ['RE-001 Linux x86-64 node #115', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', 'Python 3.14.10', 'Capstone 5.0.7', 'g++ (GCC) 16.2.1 20260810', 'GNU objdump (GNU Binutils) 2.47', 'Previous packet manifest, unchanged hashes for raw evidence', '9d1d8b8c5f9c0dc2aa6e105b6c1c3eaab59127612f224a264fb4230e4c7aa505  work/3906-level-access/before.sha256', '19a311da58d6c7e98d8a18547f92dc1deed29120c740cc98090e0395e6671cdc  verify.py', '2ab4d62fb2f699eef4dd0e90ff30206e2ccc72c10c2487e3f336d96861c22610  tools/downward_group_scan_115.py', 'ef2f5ecf28103ccaa839e614665cd202c335194386a520ebd6c0725510e49475  tests/test_downward_group_scan_115.py', 'Model pin and checkout-header failures before updating the active references', 'FAIL manifest tools/downward_group_scan_115.py', 'FAIL excerpt verbatim scanner_0x5d52bb0.objdump', 'Release compile and expected debug failures', 'release offsets verified', 'research/work-items/RE-001-node115-rocksdb-level-access/layout.cc:8:40: error: static assertion failed', 'research/work-items/RE-001-node115-rocksdb-level-access/layout.cc:20:50: error: static assertion failed', 'research/work-items/RE-001-node115-rocksdb-level-access/layout.cc:8:40: error: static assertion failed', '    8 | static_assert(offsetof(DBImpl, mutex_) == 0x700);', '      |                                        ^', '  • the comparison reduces to ‘(1856 == 1792)’', 'research/work-items/RE-001-node115-rocksdb-level-access/layout.cc:20:50: error: static assertion failed', '   20 | static_assert(offsetof(DBImpl, refitting_level_) == 0x1688);', '      |                                                  ^', '  • the comparison reduces to ‘(6040 == 5768)’', 'Prior model compared against the proposal', 'index_leaf 621 bounded accesses verified', 'prior disagreements 108', 'group_sum 621 bounded accesses verified', 'prior disagreements 108', 'scans verified 1364', 'Original packet replay', 'PASS artifact digest', 'PASS manifest README.md', 'PASS manifest records.json', 'PASS manifest frames.txt', 'PASS manifest relocations.txt', 'PASS manifest verify.py', 'PASS manifest export_excerpts.py', 'PASS manifest census.py', 'PASS manifest scanner_0x5d52bb0.objdump', 'PASS manifest stub_0x60d5390.objdump', 'PASS manifest index_leaf_0x5f6c740.objdump', 'PASS manifest group_sum_0x5f6c300.objdump', 'PASS manifest leaf_0x5da4de0.objdump', 'PASS manifest tools/downward_group_scan_115.py', 'PASS manifest tests/test_downward_group_scan_115.py', 'PASS excerpt scanner_0x5d52bb0.objdump', 'PASS excerpt stub_0x60d5390.objdump', 'PASS excerpt index_leaf_0x5f6c740.objdump', 'PASS excerpt group_sum_0x5f6c300.objdump', 'PASS excerpt leaf_0x5da4de0.objdump', 'PASS gate raw bytes 0x5d52c15', 'PASS gate in fresh objdump 0x5d52c15', 'PASS gate raw bytes 0x5f6c744', 'PASS gate in fresh objdump 0x5f6c744', 'PASS gate raw bytes 0x5da4e04', 'PASS gate in fresh objdump 0x5da4e04', 'PASS census scanner calls', 'PASS census scanner jumps', 'PASS census stub calls', 'PASS census stub jumps', 'PASS census index_leaf calls', 'PASS census index_leaf jumps', 'PASS census group_sum calls', 'PASS census group_sum jumps', 'PASS census leaf calls', 'PASS census leaf jumps', 'PASS model tests', 'ALL CHECKS PASSED', 'python3 -B -m pytest -q --tb=short tests/test_downward_group_scan_115.py tests/test_last_slot_scan_52bb0_115.py tests/test_double_accumulation_115.py tests/test_compaction_consumer_a010_115.py tests/test_level_stats_formatter_115.py tests/test_stats_level_byte_115.py tests/test_decimal_keyed_group_sum_115.py', '........................................................................ [ 52%]', '................................................................         [100%]', '136 passed in 3.93s']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if comparison_exact_mismatch((_packet / 'comparison.log').read_text().splitlines()):
        raise SystemExit('comparison.log exact mismatch')
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')

_exact_packet_check()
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
            code = raw[pos:pos+r["end"]-a]
            assert sha256(code).hexdigest() == r["sha256"]
            result[a] = (r["builds"][0]["symbol"], code)
    d = HERE.parent / "RE-002-node115-vendor-census"
    census = json.loads((d / "census.json").read_bytes())
    assert census["target"]["sha256"] == NODE
    row, = (r for r in census["records"] if r["start"] == TOTAL)
    assert row["raw_equal"] and not row["relocations"] and TOTAL not in result
    pos = row["source_offset"]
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
