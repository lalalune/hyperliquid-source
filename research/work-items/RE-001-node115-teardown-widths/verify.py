"""Recheck the teardown ranges against the pinned ELF and existing raw sources."""
import csv
import hashlib
import json
from pathlib import Path

import capstone
from abci_preflight_result115 import read_va
from elf_index import sections
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Half-open virtual address intervals around the new branch observations.
EXCERPTS = (
    (0x5d35070, 0x5d350bc), (0x5d350c0, 0x5d35145), (0x5d55986, 0x5d559b9),
    (0x5d50f72, 0x5d50f77), (0x5d51a05, 0x5d51a0a), (0x5d5a554, 0x5d5a55d),
    (0x5d5a757, 0x5d5a760), (0x5d5a771, 0x5d5a77a), (0x5d5aeaa, 0x5d5aebe),
    (0x5d5aefa, 0x5d5af0e), (0x5d5af46, 0x5d5af62), (0x5d5af6f, 0x5d5af7f),
    (0x5d5b033, 0x5d5b040), (0x5d5b061, 0x5d5b065),
)


EXPECTED_EXCERPTS_LOG_EXACT = ['RE-001 foundation a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', '0x5d35070 f30f1efa               endbr64', '0x5d35074 53                     push rbx', '0x5d35075 488b07                 mov rax, qword ptr [rdi]', '0x5d35078 4889fb                 mov rbx, rdi', '0x5d3507b ff5010                 call qword ptr [rax + 0x10]', '0x5d3507e 488b050b827b00         mov rax, qword ptr [rip + 0x7b820b]', '0x5d35085 803800                 cmp byte ptr [rax], 0', '0x5d35088 7426                   je 0x5d350b0', '0x5d3508a 8b430c                 mov eax, dword ptr [rbx + 0xc]', '0x5d3508d 8d50ff                 lea edx, [rax - 1]', '0x5d35090 89530c                 mov dword ptr [rbx + 0xc], edx', '0x5d35093 83f801                 cmp eax, 1', '0x5d35096 7408                   je 0x5d350a0', '0x5d35098 5b                     pop rbx', '0x5d35099 c3                     ret', '0x5d3509a 660f1f440000           nop word ptr [rax + rax]', '0x5d350a0 488b03                 mov rax, qword ptr [rbx]', '0x5d350a3 4889df                 mov rdi, rbx', '0x5d350a6 5b                     pop rbx', '0x5d350a7 488b4018               mov rax, qword ptr [rax + 0x18]', '0x5d350ab ffe0                   jmp rax', '0x5d350ad 0f1f00                 nop dword ptr [rax]', '0x5d350b0 b8ffffffff             mov eax, 0xffffffff', '0x5d350b5 f00fc1430c             lock xadd dword ptr [rbx + 0xc], eax', '0x5d350ba ebd7                   jmp 0x5d35093', '0x5d350c0 f30f1efa               endbr64', '0x5d350c4 48b80100000001000000   movabs rax, 0x100000001', '0x5d350ce 488b5708               mov rdx, qword ptr [rdi + 8]', '0x5d350d2 4839c2                 cmp rdx, rax', '0x5d350d5 7439                   je 0x5d35110', '0x5d350d7 488b05b2817b00         mov rax, qword ptr [rip + 0x7b81b2]', '0x5d350de 803800                 cmp byte ptr [rax], 0', '0x5d350e1 7415                   je 0x5d350f8', '0x5d350e3 8b4708                 mov eax, dword ptr [rdi + 8]', '0x5d350e6 8d50ff                 lea edx, [rax - 1]', '0x5d350e9 895708                 mov dword ptr [rdi + 8], edx', '0x5d350ec 83f801                 cmp eax, 1', '0x5d350ef 744f                   je 0x5d35140', '0x5d350f1 c3                     ret', '0x5d350f2 660f1f440000           nop word ptr [rax + rax]', '0x5d350f8 488d4f08               lea rcx, [rdi + 8]', '0x5d350fc b8ffffffff             mov eax, 0xffffffff', '0x5d35101 f00fc101               lock xadd dword ptr [rcx], eax', '0x5d35105 ebe5                   jmp 0x5d350ec', '0x5d35107 660f1f840000000000     nop word ptr [rax + rax]', '0x5d35110 4883ec18               sub rsp, 0x18', '0x5d35114 488b07                 mov rax, qword ptr [rdi]', '0x5d35117 48c7470800000000       mov qword ptr [rdi + 8], 0', '0x5d3511f 48897c2408             mov qword ptr [rsp + 8], rdi', '0x5d35124 ff5010                 call qword ptr [rax + 0x10]', '0x5d35127 488b7c2408             mov rdi, qword ptr [rsp + 8]', '0x5d3512c 488b07                 mov rax, qword ptr [rdi]', '0x5d3512f 488b4018               mov rax, qword ptr [rax + 0x18]', '0x5d35133 4883c418               add rsp, 0x18', '0x5d35137 ffe0                   jmp rax', '0x5d35139 0f1f8000000000         nop dword ptr [rax]', '0x5d35140 e92bffffff             jmp 0x5d35070', '0x5d50f72 4901c4                 add r12, rax', '0x5d50f75 7454                   je 0x5d50fcb', '0x5d51a05 4901c5                 add r13, rax', '0x5d51a08 7463                   je 0x5d51a6d', '0x5d55986 488b7f38               mov rdi, qword ptr [rdi + 0x38]', '0x5d5598a 4885ff                 test rdi, rdi', '0x5d5598d 7405                   je 0x5d55994', '0x5d5598f e82cf7fdff             call 0x5d350c0', '0x5d55994 488d0555987700         lea rax, [rip + 0x779855]', '0x5d5599b 488b7b28               mov rdi, qword ptr [rbx + 0x28]', '0x5d5599f 4883c010               add rax, 0x10', '0x5d559a3 488903                 mov qword ptr [rbx], rax', '0x5d559a6 4885ff                 test rdi, rdi', '0x5d559a9 7405                   je 0x5d559b0', '0x5d559ab e810f7fdff             call 0x5d350c0', '0x5d559b0 4889df                 mov rdi, rbx', '0x5d559b3 5b                     pop rbx', '0x5d559b4 e9f7162900             jmp 0x5fe70b0', '0x5d5a554 4885ff                 test rdi, rdi', '0x5d5a557 0f842a010000           je 0x5d5a687', '0x5d5a757 488d7001               lea rsi, [rax + 1]', '0x5d5a75b e820666900             call 0x63f0d80', '0x5d5a771 488d7001               lea rsi, [rax + 1]', '0x5d5a775 e806666900             call 0x63f0d80', '0x5d5aeaa 4885db                 test rbx, rbx', '0x5d5aead 740f                   je 0x5d5aebe', '0x5d5aeaf 488b7560               mov rsi, qword ptr [rbp + 0x60]', '0x5d5aeb3 4889df                 mov rdi, rbx', '0x5d5aeb6 4829de                 sub rsi, rbx', '0x5d5aeb9 e8c25e6900             call 0x63f0d80', '0x5d5aefa 4885db                 test rbx, rbx', '0x5d5aefd 740f                   je 0x5d5af0e', '0x5d5aeff 488b7548               mov rsi, qword ptr [rbp + 0x48]', '0x5d5af03 4889df                 mov rdi, rbx', '0x5d5af06 4829de                 sub rsi, rbx', '0x5d5af09 e8725e6900             call 0x63f0d80', '0x5d5af46 4885db                 test rbx, rbx', '0x5d5af49 0f8481000000           je 0x5d5afd0', '0x5d5af4f 488b7518               mov rsi, qword ptr [rbp + 0x18]', '0x5d5af53 4889df                 mov rdi, rbx', '0x5d5af56 4883c570               add rbp, 0x70', '0x5d5af5a 4829de                 sub rsi, rbx', '0x5d5af5d e81e5e6900             call 0x63f0d80', '0x5d5af6f 4885ed                 test rbp, rbp', '0x5d5af72 746b                   je 0x5d5afdf', '0x5d5af74 498b7510               mov rsi, qword ptr [r13 + 0x10]', '0x5d5af78 5b                     pop rbx', '0x5d5af79 4889ef                 mov rdi, rbp', '0x5d5af7c 4829ee                 sub rsi, rbp', '0x5d5b033 488d14c500000000       lea rdx, [rax*8]', '0x5d5b03b e8505a6900             call 0x63f0a90', '0x5d5b061 48c1e603               shl rsi, 3', '46 primary FDE ranges, 20519 bytes', '51 ranges including helpers and siblings, 20971 bytes, raw equality, no masks']

def excerpts_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_EXCERPTS_LOG_EXACT else 'excerpts.log'

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Offline Bash replay in README.md, Python 3.14.10 on Linux x86-64', 'python3 -B -m pytest -q --tb=short "${tests[@]}"', 'Base 528b97fb308e0010576f38f72b235d953ae0ab74 with the same 50 tests, then direct python3 -B "$f" for 19 scripts', '........................................................................ [ 19%]', '..........................................................F............. [ 39%]', '.........F...............................F.............................. [ 59%]', '........................................................................ [ 79%]', '.........................F.............................................. [ 99%]', '..                                                                       [100%]', '=================================== FAILURES ===================================', '_________________ test_release_updates_weak_half_after_destroy _________________', 'tests/test_derived_destructor_55970_115.py:164: in test_release_updates_weak_half_after_destroy', '    assert ref.weak == (before - 1) & 0xFFFFFFFF', 'E   assert 0 == ((0 - 1) & 4294967295)', 'E    +  where 0 = <derived_destructor_55970_115.Ref object at 0x7f320f5eb850>.weak', '_________________ test_zero_map_address_skips_array_and_count __________________', 'tests/test_composite_teardown_5a350_115.py:226: in test_zero_map_address_skips_array_and_count', '    assert destruct(holder) == [("return",)]', '           ^^^^^^^^^^^^^^^^', 'tools/composite_teardown_5a350_115.py:179: in destruct', '    chunk_addr = holder.chunk_ptrs[(cursor - chunk_begin) // 8]', '                 ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^', 'E   IndexError: list index out of range', '____________________ test_qword_sum_wraps_before_entry_test ____________________', 'tests/test_destructor_chain_519d0_115.py:215: in test_qword_sum_wraps_before_entry_test', '    assert destroy_chain(obj) == [', '           ^^^^^^^^^^^^^^^^^^', 'tools/destructor_chain_519d0_115.py:119: in destroy_chain', '    raise ValueError("first-chunk walk past the chunk")', 'E   ValueError: first-chunk walk past the chunk', '_____________ test_null_qword_skips_capacity_end_at_all_four_tests _____________', 'tests/test_record_string_vector_triple_5ae50_115.py:150: in test_null_qword_skips_capacity_end_at_all_four_tests', '    assert destroy({"records": [], "begin": null}) == []', '           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^', 'tools/record_string_vector_triple_5ae50_115.py:89: in destroy', '    events.append(("free_span", _span(holder["begin"], holder["cap"])))', '                                                       ^^^^^^^^^^^^^', "E   KeyError: 'cap'", '=========================== short test summary info ============================', 'FAILED tests/test_derived_destructor_55970_115.py::test_release_updates_weak_half_after_destroy', 'FAILED tests/test_composite_teardown_5a350_115.py::test_zero_map_address_skips_array_and_count', 'FAILED tests/test_destructor_chain_519d0_115.py::test_qword_sum_wraps_before_entry_test', 'FAILED tests/test_record_string_vector_triple_5ae50_115.py::test_null_qword_skips_capacity_end_at_all_four_tests', '4 failed, 358 passed in 0.97s', 'Traceback (most recent call last):', '  File "tests/test_destructor_chain_519d0_115.py", line 239, in <module>', '    main()', '    ~~~~^^', '  File "tests/test_destructor_chain_519d0_115.py", line 234, in main', '    test_qword_sum_wraps_before_entry_test()', '    ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~^^', '  File "tests/test_destructor_chain_519d0_115.py", line 215, in test_qword_sum_wraps_before_entry_test', '    assert destroy_chain(obj) == [', '           ~~~~~~~~~~~~~^^^^^', '  File "tools/destructor_chain_519d0_115.py", line 119, in destroy_chain', '    raise ValueError("first-chunk walk past the chunk")', 'ValueError: first-chunk walk past the chunk', 'Traceback (most recent call last):', '  File "tests/test_composite_destructor_50de0_115.py", line 219, in <module>', '    main()', '    ~~~~^^', '  File "tests/test_composite_destructor_50de0_115.py", line 209, in main', '    check(destroy_composite(CompositeObject(', '          ~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^', '        "wrap", ptr_first_count=(1 << 64) - 1, ptr_second=["unread"])) == [', '        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^', '  File "tools/composite_destructor_50de0_115.py", line 238, in destroy_composite', '    for pointer in _walk(obj.ptr_first, obj.ptr_second,', '                   ~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^', '                         ptr_first_count, "pointer vector"):', '                         ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^', '  File "tools/composite_destructor_50de0_115.py", line 187, in _walk', '    raise DestructorError(', '        "%s walk index %d past first chunk" % (label, i))', 'composite_destructor_50de0_115.DestructorError: pointer vector walk index 0 past first chunk', 'Updated modules, same cases', '........................................................................ [ 19%]', '........................................................................ [ 39%]', '........................................................................ [ 59%]', '........................................................................ [ 79%]', '........................................................................ [ 99%]', '..                                                                       [100%]', '362 passed in 8.07s', 'passed test_count_range_destroy_115 27 checks pass', 'passed test_string_dispose_50740_115 13 checks pass', 'passed test_string_dispose_4_115 13 checks pass', 'passed test_string_dispose_10_115 13 checks pass', 'passed test_record_teardown_509c0_115 15 checks pass', 'passed test_destructor_5d55110_115 checks pass: 15', 'passed test_destructor_5d5e5d0_115 checks pass (21 checks)', 'passed test_two_tree_destructor_115 checks pass (20 checks)', 'passed test_vector_destructor_115 checks pass (17)', 'passed test_composite_teardown_51010_115 33 checks pass', 'passed test_destructor_chain_519d0_115 32 checks pass', 'passed test_object_release_51c70_115 21 checks pass', 'passed test_list_tree_teardown_115 15 checks passed', 'passed test_tree_teardown_48str_115 21 checks pass', 'passed test_teardown_pair_115 14 model checks passed', 'passed test_composite_destructor_50de0_115 25 checks pass', 'passed test_recursive_teardown_115 aises', 'ok - test_packet_records', 'ok - test_node_pointers_read_at_qword_width', '11 tests passed', 'passed test_tree_teardown_58_115 14 checks pass', 'passed test_tree_teardown_hook_115 29 checks pass', 'scripts 19 failed invocations 0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if excerpts_log_exact_mismatch(open(_exact_dir / 'excerpts.log').read().splitlines()):
        raise AssertionError('excerpts.log exact mismatch')
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    node = Path("artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(node).hexdigest() == NODE
    print("RE-001 foundation", NODE, "capstone", capstone.__version__)
    index = sections(node)
    frames = {r["start"]: r for r in fde_extents(node)[1] if r["section"] == ".text"}
    with open("research/byte-windows.json") as handle:
        entries = {r["start"]: r for r in json.load(handle)["windows"]}
    with (HERE / "review.tsv").open() as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    previous = primary = size = total = 0
    seen = set()
    for row in rows:
        start, end, fde = (int(row[k], 16) for k in ("start", "end", "fde"))
        assert previous <= start < end
        previous = end
        frame, entry = frames[start], entries[start]
        assert frame["fde"] == fde and frame["end"] == entry["end"] == end
        assert entry["component"] == "foundation"
        body = read_va(node, index, start, end - start, True)
        assert hashlib.sha256(body).hexdigest() == row["body_sha256"] == entry["target_body_sha256"]
        source = entry["source"]
        with open(source["path"], "rb") as handle:
            handle.seek(source["offset"])
            assert handle.read(len(body)) == body
        decoded = 0
        for ins in decoder.disasm(body, start):
            assert ins.address == start + decoded
            decoded += ins.size
            for lo, hi in EXCERPTS:
                if lo <= ins.address < hi:
                    seen.add(lo)
                    print(f"{ins.address:#x} {ins.bytes.hex():<22} {ins.mnemonic} {ins.op_str}".rstrip())
        assert decoded == len(body)
        total += decoded
        if row["pull_requests"] != "-":
            primary += 1
            size += decoded
    assert (primary, size, len(rows)) == (46, 20519, 51)
    assert seen == {lo for lo, _ in EXCERPTS}
    print(primary, "primary FDE ranges,", size, "bytes")
    print(len(rows), "ranges including helpers and siblings,", total, "bytes, raw equality, no masks")


if __name__ == "__main__":
    main()
