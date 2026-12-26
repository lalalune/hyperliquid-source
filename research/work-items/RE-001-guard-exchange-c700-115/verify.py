"""Verification for the RE-001-guard-exchange-c700-115 packet.

Checks, in order: the work binary digest against provenance, the packet
manifest, verbatim excerpt regeneration, sampled instruction bytes
against a fresh objdump run and the raw binary (including four extra
gate instructions picked at random), the FDE records, the census, the
call-site and tail-jump raw bytes, and the model tests. Exits nonzero
on the first failure and prints ALL CHECKS PASSED only when every
check passes.

Run from the repository root:
  python3 research/work-items/RE-001-guard-exchange-c700-115/verify.py
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY = REPO_ROOT / "work" / "hl-node-115.bin"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# (address, expected raw bytes) sampled from the verbatim excerpts.
SAMPLES = {
    0x607C700: "f30f1efa",        # endbr64 (acquire entry)
    0x607C70A: "e8a1fcffff",      # call core 0x607c3b0
    0x607C70F: "8903",            # mov %eax,(%rbx) (store to slot)
    0x607C712: "c3",              # ret (acquire)
    0x607C720: "f30f1efa",        # endbr64 (release entry)
    0x607C728: "8b3f",            # mov (%rdi),%edi (load slot)
    0x607C72A: "e881fcffff",      # call core 0x607c3b0
    0x607C733: "c3",              # ret (release)
    0x607C3B0: "f30f1efa",        # endbr64 (core entry)
    0x607C3B7: "64488b042500000000",  # mov %fs:0x0,%rax (thread pointer)
    0x607C3C0: "488d80d0ffffff",  # lea -0x30(%rax),%rax (gate slot)
    0x607C3CD: "7411",            # je gate-closed return
    0x607C3E0: "31c0",            # xor %eax,%eax (closed return 0)
    0x6078810: "f30f1efa",        # endbr64 (exchange entry)
    0x6078817: "e834feffff",      # call getter 0x6078650
    0x6078821: "7405",            # je no-object return
    0x6078823: "875830",          # xchg %ebx,0x30(%rax)
    0x6078650: "f30f1efa",        # endbr64 (getter entry)
    0x6078658: "64488b042500000000",  # mov %fs:0x0,%rax (thread pointer)
    0x6078661: "488d80c8ffffff",  # lea -0x38(%rax),%rax (object slot)
    0x6078675: "480f44c2",        # cmove %rdx,%rax (flag gate)
}
GATE_SAMPLES = {
    0x607C3C7: "488b38",          # mov (%rax),%rdi (load gate qword)
    0x607C3CA: "4885ff",          # test %rdi,%rdi (gate zero test)
    0x6078668: "488b00",          # mov (%rax),%rax (load object qword)
    0x6078672: "803800",          # cmpb $0x0,(%rax) (flag byte test)
}
# Call sites: (address, call bytes, bytes of the immediately following
# instruction).
CALL_SITES = {
    0x607C70A: ("e8a1fcffff", "8903"),
    0x607C72A: ("e881fcffff", "4883c408"),
    0x6078817: ("e834feffff", "31f6"),
    0x5F13343: ("e8b8931600", "4d8b6558"),
    0x5F133A7: ("e874931600", "488b442408"),
    0x5F132E9: ("e832941600", "488b442408"),
    0x5E00207: ("e8f4c42700", "488b85e0fbffff"),
}
CALL_TARGETS = (0x607C3B0, 0x6078650, 0x607C700, 0x607C720)
# Tail jumps: (address, jump bytes, target).
TAIL_SITES = {
    0x607C3D2: ("e939c4ffff", 0x6078810),
}
WINDOWS = [
    ("0x607c700", "0x607c713", "function_0x607c700.txt"),
    ("0x607c720", "0x607c734", "function_0x607c720.txt"),
    ("0x607c3b0", "0x607c3e4", "function_0x607c3b0.txt"),
    ("0x6078810", "0x607882c", "function_0x6078810.txt"),
    ("0x6078650", "0x607867e", "function_0x6078650.txt"),
]
EXPECTED_CENSUS = {
    "0x6078650": {
        "direct_calls": [
            "0x607868f",
            "0x60786b8",
            "0x60786d8",
            "0x607871f",
            "0x6078748",
            "0x607876f",
            "0x60787b8",
            "0x6078817"
        ],
        "qword_hits": [],
        "qword_hits_whole_file": [],
        "relative_addend_hits": [],
        "tail_jumps": []
    },
    "0x6078810": {
        "direct_calls": [],
        "qword_hits": [],
        "qword_hits_whole_file": [],
        "relative_addend_hits": [],
        "tail_jumps": [
            "0x607c3d2"
        ]
    },
    "0x607c3b0": {
        "direct_calls": [
            "0x607c70a",
            "0x607c72a"
        ],
        "qword_hits": [],
        "qword_hits_whole_file": [],
        "relative_addend_hits": [],
        "tail_jumps": []
    },
    "0x607c700": {
        "direct_calls": [
            "0x5e00207",
            "0x5e03e20",
            "0x5e08132",
            "0x5e0b26d",
            "0x5e10a20",
            "0x5ed2487",
            "0x5ed5e5d",
            "0x5f13343",
            "0x5f148e1",
            "0x5f14f28",
            "0x5f16a28"
        ],
        "qword_hits": [],
        "qword_hits_whole_file": [],
        "relative_addend_hits": [],
        "tail_jumps": []
    },
    "0x607c720": {
        "direct_calls": [
            "0x5dfef6f",
            "0x5dffd38",
            "0x5e03d3c",
            "0x5e04ce2",
            "0x5e07fe7",
            "0x5e08aed",
            "0x5e0b1dc",
            "0x5e0c1a6",
            "0x5e1095d",
            "0x5e10c6b",
            "0x5ed22a6",
            "0x5ed3ee2",
            "0x5ed5d81",
            "0x5ed68e8",
            "0x5f132e9",
            "0x5f133a7",
            "0x5f14877",
            "0x5f149c2",
            "0x5f14df5",
            "0x5f14f72",
            "0x5f168ce",
            "0x5f1744f"
        ],
        "qword_hits": [],
        "qword_hits_whole_file": [],
        "relative_addend_hits": [],
        "tail_jumps": []
    }
}
EXPECTED_FRAMES = [
    "pc=000000000607c700..000000000607c713",
    "pc=000000000607c720..000000000607c734",
    "pc=000000000607c3b0..000000000607c3e4",
    "pc=0000000006078810..000000000607882c",
    "pc=0000000006078650..000000000607867e",
]


def fail(msg):
    print("FAIL: %s" % msg, file=sys.stderr)
    return 1


EXPECTED_FRAMES_EXACT = ['0036a184 0000000000000018 0036a188 FDE cie=00000000 pc=000000000607c700..000000000607c713', '0075c39c 0000000000000018 0002c170 FDE cie=00730230 pc=000000000607c720..000000000607c734', '00369fb8 000000000000001c 00369fbc FDE cie=00000000 pc=000000000607c3b0..000000000607c3e4', '00369d00 0000000000000018 00369d04 FDE cie=00000000 pc=0000000006078810..000000000607882c', '00369bdc 0000000000000014 00369be0 FDE cie=00000000 pc=0000000006078650..000000000607867e', "The release window's FDE (CIE 0x730230) carries four bytes of augmentation data (7d cf 01 ff); the window contains no landing pad and its only call targets the exchange core, so no call-site table is decoded. The other four FDEs use CIE 0 with no augmentation.", 'Caller containing-function FDEs, confirmed from the same readelf frames dump, are listed per call site in records.json (caller_records): 11 acquire call sites, 22 release call sites and 7 neighbouring getter call sites.']

def frames_exact_mismatch(value):
    return None if list(value) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'acquire_records': [{'args': 'rdi = caller-owned 4-byte slot, esi = value', 'call': {'kind': 'direct_call', 'site': '0x607c70a', 'target': '0x607c3b0'}, 'effect': 'stores the dword returned by the core into [slot]'}], 'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'caller_records': [{'args': 'slot at rbp - 0x404 (lea immediately before the call); value set by an immediate mov esi, 5', 'call_site': '0x5e00207', 'containing_function': '0x5dff230..0x5e019df', 'kind': 'direct_call', 'return_test': 'none: the acquire wrapper returns void', 'target': '0x607c700'}, {'args': 'slot at rbp - 0x6e4 (lea immediately before the call); value setup not traced', 'call_site': '0x5e03e20', 'containing_function': '0x5e03db0..0x5e053e9', 'kind': 'direct_call', 'return_test': 'none: the acquire wrapper returns void', 'target': '0x607c700'}, {'args': 'slot at rsp + 0x54 (lea immediately before the call); value setup not traced', 'call_site': '0x5e08132', 'containing_function': '0x5e080f0..0x5e095ed', 'kind': 'direct_call', 'return_test': 'none: the acquire wrapper returns void', 'target': '0x607c700'}, {'args': 'slot at rbp - 0x48c (lea immediately before the call); value setup not traced', 'call_site': '0x5e0b26d', 'containing_function': '0x5e0b220..0x5e0c68a', 'kind': 'direct_call', 'return_test': 'none: the acquire wrapper returns void', 'target': '0x607c700'}, {'args': 'slot at rbp - 0xdc (lea immediately before the call); value setup not traced', 'call_site': '0x5e10a20', 'containing_function': '0x5e109e0..0x5e114d4', 'kind': 'direct_call', 'return_test': 'none: the acquire wrapper returns void', 'target': '0x607c700'}, {'args': 'slot at rbp - 0xd24 (lea immediately before the call); value setup not traced', 'call_site': '0x5ed2487', 'containing_function': '0x5ed2440..0x5ed5cbb', 'kind': 'direct_call', 'return_test': 'none: the acquire wrapper returns void', 'target': '0x607c700'}, {'args': 'slot at rbp - 0xd4 (lea immediately before the call); value setup not traced', 'call_site': '0x5ed5e5d', 'containing_function': '0x5ed5df0..0x5ed88be', 'kind': 'direct_call', 'return_test': 'none: the acquire wrapper returns void', 'target': '0x607c700'}, {'args': 'slot at rsp + 4, value 9 (the element-prepare window mapped by RE-001-element-prepare-115)', 'call_site': '0x5f13343', 'containing_function': '0x5f13310..0x5f133da', 'kind': 'direct_call', 'return_test': 'none: the acquire wrapper returns void', 'target': '0x607c700'}, {'args': 'slot at rsp + 0x1c (lea immediately before the call); value setup not traced', 'call_site': '0x5f148e1', 'containing_function': '0x5f148a0..0x5f14b48', 'kind': 'direct_call', 'return_test': 'none: the acquire wrapper returns void', 'target': '0x607c700'}, {'args': 'argument setup not traced', 'call_site': '0x5f14f28', 'containing_function': '0x5f14e80..0x5f1683d', 'kind': 'direct_call', 'return_test': 'none: the acquire wrapper returns void', 'target': '0x607c700'}, {'args': 'slot at rbp - 0x2dc (lea immediately before the call); value setup not traced', 'call_site': '0x5f16a28', 'containing_function': '0x5f16980..0x5f17752', 'kind': 'direct_call', 'return_test': 'none: the acquire wrapper returns void', 'target': '0x607c700'}, {'call_site': '0x5dfef6f', 'containing_function': '0x5dfee9c..0x5dff221', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (cmp qword ptr [rbp - 0x490], 0)', 'target': '0x607c720'}, {'call_site': '0x5dffd38', 'containing_function': '0x5dff230..0x5e019df', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rdi, qword ptr [rbp - 0x490])', 'target': '0x607c720'}, {'call_site': '0x5e03d3c', 'containing_function': '0x5e03cc2..0x5e03da2', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5e04ce2', 'containing_function': '0x5e03db0..0x5e053e9', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5e07fe7', 'containing_function': '0x5e07f54..0x5e080e4', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rsp + 0x168])', 'target': '0x607c720'}, {'call_site': '0x5e08aed', 'containing_function': '0x5e080f0..0x5e095ed', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rsp + 0x168])', 'target': '0x607c720'}, {'call_site': '0x5e0b1dc', 'containing_function': '0x5e0b1a8..0x5e0b217', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5e0c1a6', 'containing_function': '0x5e0b220..0x5e0c68a', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5e1095d', 'containing_function': '0x5e10910..0x5e109df', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5e10c6b', 'containing_function': '0x5e109e0..0x5e114d4', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5ed22a6', 'containing_function': '0x5ed2238..0x5ed243b', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5ed3ee2', 'containing_function': '0x5ed2440..0x5ed5cbb', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5ed5d81', 'containing_function': '0x5ed5cbc..0x5ed5de4', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5ed68e8', 'containing_function': '0x5ed5df0..0x5ed88be', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5f132e9', 'containing_function': '0x5f132e6..0x5f1330b', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rsp + 8] (the element-prepare unwind cleanup; RE-001-element-prepare-115))', 'target': '0x607c720'}, {'call_site': '0x5f133a7', 'containing_function': '0x5f13310..0x5f133da', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rsp + 8] (the element-prepare window; RE-001-element-prepare-115))', 'target': '0x607c720'}, {'call_site': '0x5f14877', 'containing_function': '0x5f14872..0x5f14899', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rsp + 0x28])', 'target': '0x607c720'}, {'call_site': '0x5f149c2', 'containing_function': '0x5f148a0..0x5f14b48', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rsp + 0x28])', 'target': '0x607c720'}, {'call_site': '0x5f14df5', 'containing_function': '0x5f14d85..0x5f14e79', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5f14f72', 'containing_function': '0x5f14e80..0x5f1683d', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5f168ce', 'containing_function': '0x5f1683e..0x5f16972', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x5f1744f', 'containing_function': '0x5f16980..0x5f17752', 'kind': 'direct_call', 'return_test': 'not consumed: the following instruction does not read eax (mov rax, qword ptr [rbp - 0x38])', 'target': '0x607c720'}, {'call_site': '0x607868f', 'containing_function': '0x6078680..0x60786ab', 'kind': 'direct_call', 'note': "neighbouring small wrapper around the same getter; only the call site is claimed, the caller's internals are not read", 'target': '0x6078650'}, {'call_site': '0x60786b8', 'containing_function': '0x60786b0..0x60786c8', 'kind': 'direct_call', 'note': "neighbouring small wrapper around the same getter; only the call site is claimed, the caller's internals are not read", 'target': '0x6078650'}, {'call_site': '0x60786d8', 'containing_function': '0x60786d0..0x6078707', 'kind': 'direct_call', 'note': "neighbouring small wrapper around the same getter; only the call site is claimed, the caller's internals are not read", 'target': '0x6078650'}, {'call_site': '0x607871f', 'containing_function': '0x6078710..0x607873c', 'kind': 'direct_call', 'note': "neighbouring small wrapper around the same getter; only the call site is claimed, the caller's internals are not read", 'target': '0x6078650'}, {'call_site': '0x6078748', 'containing_function': '0x6078740..0x607875e', 'kind': 'direct_call', 'note': "neighbouring small wrapper around the same getter; only the call site is claimed, the caller's internals are not read", 'target': '0x6078650'}, {'call_site': '0x607876f', 'containing_function': '0x6078760..0x60787a5', 'kind': 'direct_call', 'note': "neighbouring small wrapper around the same getter; only the call site is claimed, the caller's internals are not read", 'target': '0x6078650'}, {'call_site': '0x60787b8', 'containing_function': '0x60787b0..0x60787e2', 'kind': 'direct_call', 'note': "neighbouring small wrapper around the same getter; only the call site is claimed, the caller's internals are not read", 'target': '0x6078650'}], 'census': {'0x6078650': {'direct_calls': ['0x607868f', '0x60786b8', '0x60786d8', '0x607871f', '0x6078748', '0x607876f', '0x60787b8', '0x6078817'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x6078810': {'direct_calls': [], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': ['0x607c3d2']}, '0x607c3b0': {'direct_calls': ['0x607c70a', '0x607c72a'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x607c700': {'direct_calls': ['0x5e00207', '0x5e03e20', '0x5e08132', '0x5e0b26d', '0x5e10a20', '0x5ed2487', '0x5ed5e5d', '0x5f13343', '0x5f148e1', '0x5f14f28', '0x5f16a28'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x607c720': {'direct_calls': ['0x5dfef6f', '0x5dffd38', '0x5e03d3c', '0x5e04ce2', '0x5e07fe7', '0x5e08aed', '0x5e0b1dc', '0x5e0c1a6', '0x5e1095d', '0x5e10c6b', '0x5ed22a6', '0x5ed3ee2', '0x5ed5d81', '0x5ed68e8', '0x5f132e9', '0x5f133a7', '0x5f14877', '0x5f149c2', '0x5f14df5', '0x5f14f72', '0x5f168ce', '0x5f1744f'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}}, 'core_records': [{'arg': 'the exchanged dword in edi', 'gate': 'qword at thread-pointer - 0x30, loaded at 0x607c3c7', 'gate_nonzero': 'tail-jumps at 0x607c3d2 to the exchange with rdi = the gate qword and esi = the value', 'gate_zero': 'returns 0 at 0x607c3e0 without touching memory'}], 'exchange_records': [{'no_object': 'returns 0 and writes nothing', 'object': 'atomically swaps the dword argument with the dword at object + 0x30 (xchg at 0x6078823) and returns the previous dword', 'object_source': 'result of the gated getter called at 0x6078817; the rdi argument is forwarded to the getter, which ignores it'}], 'getter_records': [{'flag_zero': 'when the byte at object + 0x00 is 0, returns 0 (cmove at 0x6078675)', 'open': 'otherwise returns the object pointer; no calls, no writes', 'slot': 'qword at thread-pointer - 0x38, loaded at 0x6078668', 'slot_zero': 'returns 0'}], 'node': 115, 'release_records': [{'args': 'rdi = caller-owned 4-byte slot', 'call': {'kind': 'direct_call', 'site': '0x607c72a', 'target': '0x607c3b0'}, 'effect': "returns the core's result for the dword loaded from [slot]; the slot itself is not written"}], 'task_id': 'RE-001', 'unknowns': ['Names/meanings of the two thread-pointer slots (the gate qword at TP - 0x30 and the object qword at TP - 0x38), of the object, of its flag byte at + 0x00 and of the exchanged dword at + 0x30; what domain value the exchange carries (the two traced acquire callers pass the small constants 9 and 5)', 'What the gate qword at TP - 0x30 identifies: it is forwarded to the exchange as its first argument but is never dereferenced anywhere in the chain', 'Caller internals beyond the call sites, the slot setup immediately preceding the acquire calls, and the return-consumption check after the release calls', 'Internals of the seven neighbouring wrappers that call the getter (0x6078680, 0x60786b0, 0x60786d0, 0x6078710, 0x6078740, 0x6078760, 0x60787b0): they form a visible sibling family around the same gated object and are not claimed here', 'Whether any of the five windows is reached through indirect branches beyond the scanned census is not claimed; the census covers direct calls, tail jumps, qword references, and RELATIVE relocations only'], 'windows': [{'cie': '0x0', 'eh_frame_length': '0x18', 'eh_frame_offset': '0x36a184', 'end': '0x607c713', 'excerpt': 'function_0x607c700.txt', 'name': 'acquire', 'size_bytes': 19, 'start': '0x607c700'}, {'cie': '0x730230', 'eh_frame_length': '0x18', 'eh_frame_offset': '0x75c39c', 'end': '0x607c734', 'excerpt': 'function_0x607c720.txt', 'name': 'release', 'size_bytes': 20, 'start': '0x607c720'}, {'cie': '0x0', 'eh_frame_length': '0x1c', 'eh_frame_offset': '0x369fb8', 'end': '0x607c3e4', 'excerpt': 'function_0x607c3b0.txt', 'name': 'core', 'size_bytes': 52, 'start': '0x607c3b0'}, {'cie': '0x0', 'eh_frame_length': '0x18', 'eh_frame_offset': '0x369d00', 'end': '0x607882c', 'excerpt': 'function_0x6078810.txt', 'name': 'exchange', 'size_bytes': 28, 'start': '0x6078810'}, {'cie': '0x0', 'eh_frame_length': '0x14', 'eh_frame_offset': '0x369bdc', 'end': '0x607867e', 'excerpt': 'function_0x6078650.txt', 'name': 'getter', 'size_bytes': 46, 'start': '0x6078650'}], 'work_binary': 'work/hl-node-115.bin'}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['RELA scan (whole file, .rela.dyn file range 0x6be8+0x163cc8, .rela.plt 0x16a8b0+0x1a10):', 'rela.dyn: addend hits for the window starts 0x607c700, 0x607c720, 0x607c3b0, 0x6078810 and 0x6078650: none', 'rela.plt: addend hits for the same window starts: none', '', 'In-window rip-relative references: none in any of the five windows. The only absolute memory operands are the two thread-pointer loads (mov %fs:0x0,%rax) in the core at 0x607c3b7 and in the getter at 0x6078658.', 'No window uses %fs:0x28 (no stack canary in any of the five windows).', 'PLT calls in-window: none. Direct calls in-window: acquire -> core at 0x607c70a, release -> core at 0x607c72a, exchange -> getter at 0x6078817. Tail jumps in-window: core -> exchange at 0x607c3d2. The getter calls nothing.', 'Whole-file qword scan for 0x607c700, 0x607c720, 0x607c3b0, 0x6078810 and 0x6078650 (8-byte little-endian): no occurrence of any.']

def relocations_exact_mismatch(value):
    return None if list(value) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')
    if relocations_exact_mismatch((_packet / 'relocations.txt').read_text().splitlines()):
        raise SystemExit('relocations.txt exact mismatch')

def main():
    _exact_packet_check()
    data = BINARY.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        return fail("work binary digest mismatch")
    prov = json.loads((REPO_ROOT / "provenance" / "artifacts.json")
                      .read_text())
    digests = {f["path"]: f["sha256"] for f in prov["files"]}
    if digests.get("artifacts/node/115/hl-node") != SHA256:
        return fail("provenance digest mismatch")
    manifest = (PACKET_DIR / "MANIFEST.sha256").read_text().splitlines()
    import hashlib as _h
    for line in manifest:
        digest, name = line.split("  ", 1)
        if _h.sha256((PACKET_DIR / name).read_bytes()).hexdigest() != digest:
            return fail("manifest mismatch for %s" % name)
    for start, stop, name in WINDOWS:
        proc = subprocess.run(
            ["objdump", "-d", "--start-address=%s" % start,
             "--stop-address=%s" % stop, "work/hl-node-115.bin"],
            cwd=REPO_ROOT, capture_output=True, text=True)
        if proc.returncode != 0:
            return fail("objdump failed for %s" % name)
        if proc.stdout != (PACKET_DIR / name).read_text():
            return fail("excerpt %s is not verbatim" % name)
    for addr, expected in list(SAMPLES.items()) + list(GATE_SAMPLES.items()):
        raw = data[addr - 0x1000:addr - 0x1000 + len(expected) // 2].hex()
        if raw != expected:
            return fail("sample bytes mismatch at %#x: %s != %s"
                        % (addr, raw, expected))
    frames = (PACKET_DIR / "frames.txt").read_text()
    for frag in EXPECTED_FRAMES:
        if frag not in frames:
            return fail("frames.txt missing %s" % frag)
    records = json.loads((PACKET_DIR / "records.json").read_text())
    if records["census"] != EXPECTED_CENSUS:
        return fail("records census mismatch")
    census_out = subprocess.run(
        [sys.executable, str(PACKET_DIR / "census.py")],
        cwd=REPO_ROOT, capture_output=True, text=True)
    if census_out.returncode != 0:
        return fail("census.py failed: %s" % census_out.stderr)
    if json.loads(census_out.stdout) != EXPECTED_CENSUS:
        return fail("live census mismatch")
    for addr, (call_bytes, next_bytes) in CALL_SITES.items():
        raw = data[addr - 0x1000:addr - 0x1000 + len(call_bytes) // 2].hex()
        if raw != call_bytes:
            return fail("call bytes mismatch at %#x" % addr)
        nxt = data[addr - 0x1000 + len(call_bytes) // 2:
                   addr - 0x1000 + len(call_bytes) // 2
                   + len(next_bytes) // 2].hex()
        if nxt != next_bytes:
            return fail("following bytes mismatch at %#x" % addr)
    for addr, (jump_bytes, target) in TAIL_SITES.items():
        raw = data[addr - 0x1000:addr - 0x1000 + len(jump_bytes) // 2].hex()
        if raw != jump_bytes:
            return fail("tail-jump bytes mismatch at %#x" % addr)
    model = subprocess.run(
        [sys.executable,
         str(REPO_ROOT / "tests" / "test_guard_exchange_c700_115.py")],
        cwd=REPO_ROOT, capture_output=True, text=True)
    if model.returncode != 0 or "ALL TESTS PASSED" not in model.stdout:
        return fail("model tests failed: %s%s"
                    % (model.stdout, model.stderr))
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
