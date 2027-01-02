#!/usr/bin/env python3
"""RE-004 #3908: node #115 spot TWAP state views (0x2a80cb0, 0x2a81550).

Reads the pinned ELF as data. FDE extents, instruction anchors, constants, the
Location records and the slot relocations are checked against the bytes. The two
view bodies run in the repository's offline interpreter (tools/x86_115.py) with
recording stubs for the outcome lookup, the formatter, allocation and the panic
helpers; compiler-builtins round runs from its own bytes. Each interpreted result
is compared with an independent Python specification, and the logical fields are
written as vectors for the Rust test in src/node115-spot-scalar-conversions.
The captured binary is never executed.
"""
import argparse
from collections import Counter
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import random
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS = ROOT / "src/node115-spot-scalar-conversions/tests/view_vectors.tsv"
RECORDS = HERE / "records.json"

TRIGGER, RUNNING, PRODUCER, CALLER, RUNNING_CALLER, ROUND = (
    0x2a80cb0, 0x2a81550, 0x2d36860, 0x22e5090, 0x2d2e170, 0x63efe40)
FDE = {TRIGGER: 0x2a8113f, RUNNING: 0x2a81a68, PRODUCER: 0x2d3764c, CALLER: 0x22e537d,
       RUNNING_CALLER: 0x2d2e979, ROUND: 0x63efeb1}
LOOKUP, FORMAT, CHAR_FMT, U64_FMT, ALLOC, ALLOC_ERROR = (
    0x3c087b0, 0x141e3a0, 0x168a370, 0x1689420, 0x6355830, 0x141e264)
BOUNDS, UNWRAP, OVERFLOW = 0x1680cbf, 0x1680c10, 0x1681e40
SLOTS = {0x64e5a60: LOOKUP, 0x64df6e8: FORMAT, 0x64dfee8: CHAR_FMT, 0x64df6c8: U64_FMT,
         0x64df480: ALLOC, 0x64df498: ALLOC_ERROR, 0x64df620: BOUNDS, 0x64df830: UNWRAP,
         0x64df848: OVERFLOW, 0x64e1890: ROUND}
LOC_PAIR, LOC_TOKEN, LOC_SUB = 0x6492f08, 0x64768d8, 0x6476a30
LOCATIONS = {LOC_PAIR: ("l1/src/spot_meta.rs", 590, 25), LOC_TOKEN: ("l1/src/spot_meta.rs", 119, 33),
             LOC_SUB: ("l1/src/spot_meta.rs", 1055, 9)}
TEMPLATE, AT_CHAR, HASH_CHAR, PURR = 0x433517, 0x45a1d0, 0x45a124, 0x7db4e1
SIZE_TABLE, PRICE_TABLE = 0x60d448, 0x5ed748
CONSTANTS = {0x459a60: 1000.0, 0x459090: 2.0 ** 64, 0x459360: 2.0 ** 63,
             0x458d58: float.fromhex("0x1.fffffffffffffp+63"), 0x458cd0: 1e8,
             0x451210: None, 0x450170: None}
MAX = (1 << 64) - 1
E8 = 100_000_000

# Fixture addresses inside the interpreter heap.
H = x.HEAP_BASE
OUT, STATE, META = H, H + 0x100, H + 0x200
PAIR_AT, TOKEN_AT, ARENA = H + 0x1000, H + 0x8000, H + 0x100000
MAP = META + 0x48

# (va, hex) anchors. Producer path B builds the 0x58-byte state S that the trigger
# view reads; 0x2d2e170 builds the 0x68-byte state T that the running view reads.
ANCHORS = [
    (0x2d2e272, "0f1006"),  # movups xmm0,XMMWORD PTR [rsi] | R+0x00..
    (0x2d2e275, "0f104e10"),  # movups xmm1,XMMWORD PTR [rsi+0x10] | R+0x10..
    (0x2d2e279, "0f29442470"),  # movaps XMMWORD PTR [rsp+0x70],xmm0 | -> T+0x00
    (0x2d2e27e, "0f298c2480000000"),  # movaps XMMWORD PTR [rsp+0x80],xmm1 | -> T+0x10
    (0x2d2e286, "488b4e20"),  # mov rcx,QWORD PTR [rsi+0x20] | R+0x20
    (0x2d2e28a, "48898c2490000000"),  # mov QWORD PTR [rsp+0x90],rcx | -> T+0x20
    (0x2d2e292, "4889842498000000"),  # mov QWORD PTR [rsp+0x98],rax | T+0x28 = ms
    (0x2d2e2b0, "0f57c0"),  # xorps xmm0,xmm0 | zero
    (0x2d2e2b3, "0f298424a0000000"),  # movaps XMMWORD PTR [rsp+0xa0],xmm0 | T+0x30, T+0x38 = 0
    (0x2d2e2bb, "48c78424b000000001000000"),  # mov QWORD PTR [rsp+0xb0],0x1 | T+0x40 = 1
    (0x2d2e2c7, "488dbc2458010000"),  # lea rdi,[rsp+0x158] | rdi = view
    (0x2d2e2cf, "488d742470"),  # lea rsi,[rsp+0x70] | rsi = T
    (0x2d2e184, "488d5e58"),  # lea rbx,[rsi+0x58] | rbx = R+0x58 (user)
    (0x2d2e190, "488d6e4c"),  # lea rbp,[rsi+0x4c] | rbp = R+0x4c (12-byte time)
    (0x2d2e19c, "8b7e40"),  # mov edi,DWORD PTR [rsi+0x40] | edi = R+0x40
    (0x2d2e19f, "8b4644"),  # mov eax,DWORD PTR [rsi+0x44] | eax = R+0x44
    (0x2d2e1a2, "8b4e48"),  # mov ecx,DWORD PTR [rsi+0x48] | ecx = R+0x48
    (0x2d2e220, "81c7c506f5ff"),  # add edi,0xfff506c5 | days - 719163
    (0x2d2e229, "4869ff80510100"),  # imul rdi,rdi,0x15180 | * 86400
    (0x2d2e240, "4869cfe8030000"),  # imul rcx,rdi,0x3e8 | * 1000
    (0x2d2e29a, "488b4500"),  # mov rax,QWORD PTR [rbp+0x0] | R+0x4c qword
    (0x2d2e2a6, "8b4508"),  # mov eax,DWORD PTR [rbp+0x8] | R+0x54 dword
    (0x2d2e2d4, "e87732d5ff"),  # call 2a81550 | call 0x2a81550
    (0x2d36a84, "e807e65aff"),  # call 22e5090 | call 0x22e5090 (accepted record at rsp+0x210)
    (0x2d36a89, "0fb7842410020000"),  # movzx eax,WORD PTR [rsp+0x210] | record tag word
    (0x2d36a91, "3da2010000"),  # cmp eax,0x1a2 | cmp 0x1a2
    (0x2d36a96, "0f85db010000"),  # jne 2d36c77 | reject path
    (0x2d36a9c, "488b8c2418020000"),  # mov rcx,QWORD PTR [rsp+0x218] | rcx = record+0x08
    (0x2d36aa4, "0fb6842420020000"),  # movzx eax,BYTE PTR [rsp+0x220] | al = record+0x10
    (0x2d36aac, "0f10842440020000"),  # movups xmm0,XMMWORD PTR [rsp+0x240] | record+0x30..0x40
    (0x2d36ab4, "0f118424af000000"),  # movups XMMWORD PTR [rsp+0xaf],xmm0 | -> rsp+0xaf
    (0x2d36abc, "0f10842431020000"),  # movups xmm0,XMMWORD PTR [rsp+0x231] | record+0x21..0x31
    (0x2d36ac4, "0f298424a0000000"),  # movaps XMMWORD PTR [rsp+0xa0],xmm0 | -> rsp+0xa0
    (0x2d36acc, "0f10842421020000"),  # movups xmm0,XMMWORD PTR [rsp+0x221] | record+0x11..0x21
    (0x2d36ad4, "0f29842490000000"),  # movaps XMMWORD PTR [rsp+0x90],xmm0 | -> rsp+0x90
    (0x2d36adc, "0f10842497000000"),  # movups xmm0,XMMWORD PTR [rsp+0x97] | rsp+0x97 = record+0x18
    (0x2d36ae4, "0f29842460010000"),  # movaps XMMWORD PTR [rsp+0x160],xmm0 | -> rsp+0x160
    (0x2d36aec, "0f108424a7000000"),  # movups xmm0,XMMWORD PTR [rsp+0xa7] | rsp+0xa7 = record+0x28
    (0x2d36af4, "0f29842470010000"),  # movaps XMMWORD PTR [rsp+0x170],xmm0 | -> rsp+0x170
    (0x2d36afc, "488b9424b7000000"),  # mov rdx,QWORD PTR [rsp+0xb7] | rsp+0xb7 = record+0x38
    (0x2d36b04, "4889942480010000"),  # mov QWORD PTR [rsp+0x180],rdx | -> rsp+0x180
    (0x2d36b0c, "498b6d48"),  # mov rbp,QWORD PTR [r13+0x48] | id = counter
    (0x2d36b10, "4889ea"),  # mov rdx,rbp
    (0x2d36b13, "48ffc2"),  # inc rdx | id + 1
    (0x2d36b16, "48c7c6ffffffff"),  # mov rsi,0xffffffffffffffff | u64::MAX
    (0x2d36b1d, "480f45f2"),  # cmovne rsi,rdx | saturate
    (0x2d36b21, "49897548"),  # mov QWORD PTR [r13+0x48],rsi | store counter
    (0x2d36b25, "3c02"),  # cmp al,0x2 | option byte 2
    (0x2d36b27, "0f8510020000"),  # jne 2d36d3d | jne path B
    (0x2d36ddf, "418b542410"),  # mov edx,DWORD PTR [r12+0x10] | user +0x10 dword
    (0x2d36de4, "89942480000000"),  # mov DWORD PTR [rsp+0x80],edx | -> S+0x50
    (0x2d36deb, "410f100424"),  # movups xmm0,XMMWORD PTR [r12] | user 16 bytes
    (0x2d36df0, "0f11442470"),  # movups XMMWORD PTR [rsp+0x70],xmm0 | -> S+0x40
    (0x2d36df5, "48894c2430"),  # mov QWORD PTR [rsp+0x30],rcx | S+0x00 = record+0x08
    (0x2d36dfa, "2401"),  # and al,0x1 | and al,1
    (0x2d36dfc, "88442438"),  # mov BYTE PTR [rsp+0x38],al | S+0x08
    (0x2d36e00, "0f28842460010000"),  # movaps xmm0,XMMWORD PTR [rsp+0x160] | record+0x18..0x28
    (0x2d36e08, "0f288c2470010000"),  # movaps xmm1,XMMWORD PTR [rsp+0x170] | record+0x28..0x38
    (0x2d36e10, "0f11442440"),  # movups XMMWORD PTR [rsp+0x40],xmm0 | -> S+0x10
    (0x2d36e15, "0f114c2450"),  # movups XMMWORD PTR [rsp+0x50],xmm1 | -> S+0x20
    (0x2d36e1a, "488b842480010000"),  # mov rax,QWORD PTR [rsp+0x180] | record+0x38 qword
    (0x2d36e22, "4889442460"),  # mov QWORD PTR [rsp+0x60],rax | -> S+0x30
    (0x2d36e27, "4889742468"),  # mov QWORD PTR [rsp+0x68],rsi | S+0x38 = ms
    (0x2d36e2c, "488b542418"),  # mov rdx,QWORD PTR [rsp+0x18] | metadata owner
    (0x2d36e31, "4883c210"),  # add rdx,0x10 | +0x10
    (0x2d36e35, "488dbc2490000000"),  # lea rdi,[rsp+0x90] | rdi = view
    (0x2d36e3d, "488d742430"),  # lea rsi,[rsp+0x30] | rsi = S
    (0x2d36e42, "e8699ed4ff"),  # call 2a80cb0 | call 0x2a80cb0
    (0x2d36fad, "0f10442430"),  # movups xmm0,XMMWORD PTR [rsp+0x30] | S+0x00
    (0x2d36fb2, "0f104c2440"),  # movups xmm1,XMMWORD PTR [rsp+0x40] | S+0x10
    (0x2d36fb7, "0f10542450"),  # movups xmm2,XMMWORD PTR [rsp+0x50] | S+0x20
    (0x2d36fbc, "0f105c2460"),  # movups xmm3,XMMWORD PTR [rsp+0x60] | S+0x30
    (0x2d36fc1, "0f299c24c0000000"),  # movaps XMMWORD PTR [rsp+0xc0],xmm3
    (0x2d36fc9, "0f299424b0000000"),  # movaps XMMWORD PTR [rsp+0xb0],xmm2
    (0x2d36fd1, "0f298c24a0000000"),  # movaps XMMWORD PTR [rsp+0xa0],xmm1
    (0x2d36fd9, "0f29842490000000"),  # movaps XMMWORD PTR [rsp+0x90],xmm0 | -> rsp+0x90
    (0x2d36fe1, "4889ac2458010000"),  # mov QWORD PTR [rsp+0x158],rbp | key rsp+0x158 = id
    (0x2d3709f, "488b542418"),  # mov rdx,QWORD PTR [rsp+0x18] | metadata owner
    (0x2d370a4, "4883c210"),  # add rdx,0x10 | +0x10
    (0x2d370c1, "4889ac2448020000"),  # mov QWORD PTR [rsp+0x248],rbp | R+0x38 = id
    (0x2d370c9, "0f28842460010000"),  # movaps xmm0,XMMWORD PTR [rsp+0x160] | record+0x18..
    (0x2d370d1, "0f288c2470010000"),  # movaps xmm1,XMMWORD PTR [rsp+0x170] | record+0x28..
    (0x2d370d9, "0f29842410020000"),  # movaps XMMWORD PTR [rsp+0x210],xmm0 | -> R+0x00
    (0x2d370e1, "0f298c2420020000"),  # movaps XMMWORD PTR [rsp+0x220],xmm1 | -> R+0x10
    (0x2d370e9, "488b842480010000"),  # mov rax,QWORD PTR [rsp+0x180] | record+0x38 qword
    (0x2d370f1, "4889842430020000"),  # mov QWORD PTR [rsp+0x230],rax | -> R+0x20
    (0x2d37117, "4889942438020000"),  # mov QWORD PTR [rsp+0x238],rdx | R+0x28 = metadata
    (0x2d3711f, "48898c2440020000"),  # mov QWORD PTR [rsp+0x240],rcx | R+0x30 = record vector
    (0x2d37127, "488db42410020000"),  # lea rsi,[rsp+0x210] | rsi = R
    (0x2d3712f, "4c89f7"),  # mov rdi,r14 | rdi = state
    (0x2d37132, "e83970ffff"),  # call 2d2e170 | call 0x2d2e170
    (0x2d374b1, "488d942490000000"),  # lea rdx,[rsp+0x90] | rdx = value rsp+0x90
    (0x2d374b9, "e8b2df99ff"),  # call 26d5470 | call 0x26d5470
    (0x2d36f68, "488dbc2410020000"),  # lea rdi,[rsp+0x210] | rdi = entry slot
    (0x2d36f70, "488d942490010000"),  # lea rdx,[rsp+0x190] | rdx = user
    (0x2d36f78, "4c89f6"),  # mov rsi,r14 | rsi = state+0x38
    (0x2d36f7b, "e830ad0700"),  # call 2db1cb0 | call 0x2db1cb0
    (0x2d36f80, "488dbc2410020000"),  # lea rdi,[rsp+0x210] | rdi = entry slot
    (0x2d36f88, "e853b86eff"),  # call 24227e0 | call 0x24227e0 -> r14
    (0x2d373b8, "498b4608"),  # mov rax,QWORD PTR [r14+0x8] | root = [r14+0x8]
    (0x2d373c9, "0fb7b02a040000"),  # movzx esi,WORD PTR [rax+0x42a] | len u16 at node+0x42a
    (0x2d373d0, "4c6bc658"),  # imul r8,rsi,0x58 | value stride 0x58
    (0x2d373e8, "483b6cc810"),  # cmp rbp,QWORD PTR [rax+rcx*8+0x10] | key i at node+0x8+8i
    (0x2d37415, "488b84c830040000"),  # mov rax,QWORD PTR [rax+rcx*8+0x430] | child at node+0x430+8i
    (0x2d3741f, "4829f8"),  # sub rax,rdi | value address
    (0x2d37422, "4883c008"),  # add rax,0x8
    (0x2d3742e, "48894850"),  # mov QWORD PTR [rax+0x50],rcx | value+0x50
    (0x2d3743a, "0f114040"),  # movups XMMWORD PTR [rax+0x40],xmm0 | value+0x40
    (0x2d3745e, "0f115830"),  # movups XMMWORD PTR [rax+0x30],xmm3 | value+0x30
    (0x2d37462, "0f115020"),  # movups XMMWORD PTR [rax+0x20],xmm2 | value+0x20
    (0x2d37466, "0f114810"),  # movups XMMWORD PTR [rax+0x10],xmm1 | value+0x10
    (0x2d3746a, "0f1100"),  # movups XMMWORD PTR [rax],xmm0 | value+0x00
    (0x2d37471, "4983c608"),  # add r14,0x8 | entry map = r14+0x8
    (0x2d3747d, "4889ac2418010000"),  # mov QWORD PTR [rsp+0x118],rbp | entry key = id
]


def require(condition, message):
    if not condition:
        raise SystemExit("verify: " + message)


def f2b(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def b2f(bits):
    return struct.unpack("<d", struct.pack("<Q", bits & MAX))[0]


def blob_at(image, va, size):
    off = image.offset(va)
    return bytes(image.blob[off:off + size])


def tables(image):
    size = [b2f(int.from_bytes(blob_at(image, SIZE_TABLE + 8 * i, 8), "little")) for i in range(256)]
    price = [b2f(int.from_bytes(blob_at(image, PRICE_TABLE + 8 * i, 8), "little")) for i in range(256)]
    third = blob_at(image, 0x91b7c0, 8 * 256)
    require(third == blob_at(image, SIZE_TABLE, 8 * 256) == blob_at(image, PRICE_TABLE, 8 * 256),
            "the three 256-entry tables differ")
    iterative = [1.0]
    for _ in range(255):
        iterative.append(iterative[-1] * 10.0)
    require(size == iterative and price == iterative, "divisor tables are not the iterated x10.0 table")
    exact = [i for i in range(256) if iterative[i] == float(10 ** i)]
    return size, price, {"entries": 256, "equal": True, "iterated_times_ten": True,
                         "addresses": [hex(SIZE_TABLE), hex(PRICE_TABLE), "0x91b7c0"],
                         "first_not_correctly_rounded": min(set(range(256)) - set(exact))}


def static_checks(image):
    facts = {}
    for start, end in FDE.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    facts["fde"] = {hex(s): [hex(s), hex(e), e - s, hashlib.sha256(blob_at(image, s, e - s)).hexdigest()]
                    for s, e in FDE.items()}
    rel = image.relative()
    for slot, target in SLOTS.items():
        require(rel.get(slot) == target, "slot %#x" % slot)
    for loc, want in LOCATIONS.items():
        require(image.location(loc, rel) == want, "Location %#x" % loc)
    for va, value in CONSTANTS.items():
        if value is not None:
            require(b2f(int.from_bytes(blob_at(image, va, 8), "little")) == value, "constant %#x" % va)
    require(blob_at(image, 0x451210, 16).hex() == "00003043000030450000000000000000", "lane words")
    require(blob_at(image, 0x450170, 16).hex() == "00000000000030430000000000003045", "lane bias")
    require(blob_at(image, AT_CHAR, 4) == b"@\0\0\0" and blob_at(image, HASH_CHAR, 4) == b"#\0\0\0", "chars")
    require(blob_at(image, PURR, 9) == b"PURR/USDC", "first pair name")
    for va, want in ANCHORS:
        require(blob_at(image, va, len(want) // 2).hex() == want, "anchor %#x" % va)
    # Direct call destinations among the anchors.
    for va, dest in [(0x2d36a84, CALLER), (0x2d36e42, TRIGGER), (0x2d374b9, 0x26d5470),
                     (0x2d37132, RUNNING_CALLER), (0x2d2e2d4, RUNNING), (0x2d36f7b, 0x2db1cb0),
                     (0x2d36f88, 0x24227e0)]:
        rel32 = struct.unpack("<i", blob_at(image, va + 1, 4))[0]
        require(va + 5 + rel32 == dest, "call %#x" % va)
    # Minutes divide: ((ms >> 5) * M) >> 69 with M = 0x45e7b272f608771 equals ms // 60000 when the
    # excess e = 1875 * M - 2^69 satisfies e * 2^59 < 2^69 (every ms >> 5 is below 2^59).
    for va in (0x2a80ffb, 0x2a8192a):
        require(blob_at(image, va, 10).hex() == "48ba7187602f277b5e04", "minutes multiplier at %#x" % va)
    magic = 0x45e7b272f608771
    excess = 1875 * magic - (1 << 69)
    require(0 <= excess and excess << 59 < 1 << 69, "minutes multiplier bound")
    facts["minutes_divide"] = {"multiplier": hex(magic), "pre_shift": 5, "post_shift": 69, "excess": excess}
    # Admitted creation durations 5..=10080 minutes come back unchanged (spec of both bodies).
    require(all(minutes_from_ms(round_half_away(float(m) * 60.0 * 1000.0)) == m for m in range(0, 10082)),
            "duration round trip")
    facts["duration_round_trip"] = "minutes m in 0..=10081: m*60 -> view minutes == m"
    # Every rel32 E8 in .text whose destination is one of the two views.
    text_va, text = image.text_bytes()
    callers = {TRIGGER: [], RUNNING: []}
    at = text.find(b"\xe8")
    while at != -1 and at + 5 <= len(text):
        dest = text_va + at + 5 + struct.unpack_from("<i", text, at + 1)[0]
        if dest in callers:
            site = text_va + at
            callers[dest].append([hex(site), hex(image.fde(site)[0])])
        at = text.find(b"\xe8", at + 1)
    require([c[0] for c in callers[TRIGGER]] == ["0x229ce84", "0x2c2f4f7", "0x2d32c5f", "0x2d36e42"],
            "trigger view callers")
    require([c[0] for c in callers[RUNNING]] == ["0x229c9a6", "0x2c2f39d", "0x2d2e2d4", "0x2d30479",
                                                 "0x2d32c50"], "running view callers")
    facts["callers"] = {hex(k): v for k, v in callers.items()}
    facts["anchors"] = len(ANCHORS)
    facts["slots"] = {hex(k): hex(v) for k, v in SLOTS.items()}
    facts["locations"] = {hex(k): "%s:%d:%d" % v for k, v in LOCATIONS.items()}
    return facts


# ----------------------------------------------------------------- specification

class Case:
    FIELDS = ("kind", "pair", "npairs", "base", "quote", "ntokens", "base_sz", "quote_wei",
              "lk_tag", "lk_value", "lots", "secs", "price", "extra_a", "extra_b", "stamp", "flags")

    def __init__(self, **kw):
        for name in self.FIELDS:
            setattr(self, name, kw[name])
        self.alloc_fail = kw.get("alloc_fail", False)

    def row(self):
        return [str(getattr(self, n)) for n in self.FIELDS]


USER = bytes(range(0x31, 0x45))  # 20 bytes


def token_bytes(case):
    """(byte +0x48, byte +0x49) for each fixture token near the two selected indices."""
    out = {}
    for t in {case.base, case.quote}:
        out[t] = [0x66, 0x77]
    out[case.base][0] = case.base_sz
    out[case.quote][1] = case.quote_wei
    return out


def spec(case, size_table, price_table):
    """Independent reading of both bodies. Returns ('ok', fields) or ('panic', what)."""
    if case.pair >= case.npairs:
        return "panic", ("pair", case.pair, case.npairs)
    if case.lk_tag < 2:
        n = MAX if case.lk_value * 10 > MAX else case.lk_value * 10
        n = MAX if n + case.lk_tag > MAX else n + case.lk_tag
        ident = MAX if n + E8 > MAX else n + E8
        name = "#%d" % (ident - E8)
    elif case.pair == 0:
        if case.alloc_fail:
            return "panic", ("alloc",)
        name = "PURR/USDC"
    elif case.pair < E8:
        name = "@%d" % case.pair
    else:
        name = "#%d" % (case.pair - E8)
    tok = token_bytes(case)

    def base_sz():
        if case.base >= case.ntokens:
            raise Stop("token")
        return tok[case.base][0]

    def price_exp():
        if case.quote >= case.ntokens or case.base >= case.ntokens:
            raise Stop("token")
        if tok[case.quote][1] < tok[case.base][0]:
            raise Stop("sub")
        return tok[case.quote][1] - tok[case.base][0]

    def size(raw):
        if raw == 0:
            return 0.0
        idx = base_sz()
        if idx >= len(size_table):
            raise Stop("table")
        return float(raw) / size_table[idx]

    ms = round_half_away(b2f(f2b(b2f(case.secs) * 1000.0)))
    try:
        fields = {"name": name}
        if case.kind == 0:
            fields["size"] = size(case.lots)
            exp = price_exp()
            fields["opt_tag"] = int(case.price != 0)
            fields["opt_value"] = float(case.price) / price_table[exp]
            fields["trigger"] = (float(case.extra_a) / price_table[exp], case.extra_b)
        else:
            fields["size"] = size(case.lots)
            fields["executed_size"] = size(case.extra_a)
            if case.price != 0:
                fields["opt_tag"], fields["opt_value"] = 1, float(case.price) / price_table[price_exp()]
            else:
                fields["opt_tag"], fields["opt_value"] = 0, ms  # inactive payload: rounded ms
            fields["executed_notional"] = float(case.extra_b) / 1e8
            fields["trigger"] = None
    except Stop as stop:
        return "panic", (stop.args[0],)
    fields["minutes"] = minutes_from_ms(ms)
    fields["stamp"] = case.stamp
    fields["flags"] = case.flags
    return "ok", fields


class Stop(Exception):
    pass


def round_half_away(value):
    if value != value or math.isinf(value):
        return value
    magnitude = math.floor(abs(Fraction(value)) + Fraction(1, 2))
    return math.copysign(float(magnitude), value)


def minutes_from_ms(ms):
    if ms != ms or math.isinf(ms):
        clamped = 0.0
    else:
        clamped = min(max(ms, 0.0), 2.0 ** 64)
    whole = MAX if clamped >= 2.0 ** 64 else int(clamped)
    return whole // 60000


# ------------------------------------------------------------------ interpreter

class Fixture:
    def __init__(self, case):
        self.case = case
        self.calls = []
        self.arena = ARENA
        self.strings = {}


def machine_for(image, patches=None):
    m = x.Machine(image, patches)
    for slot, target in SLOTS.items():
        m.memory.statics[slot] = target
    m.real = frozenset([ROUND])
    return m


def install(m, fix):
    case = fix.case
    mem = m.memory

    def alloc_bytes(data):
        at = fix.arena
        fix.arena += (len(data) + 15) & ~15
        if data:
            mem.put_bytes(at, data)
        return at

    def lookup(mm):
        require(mm.regs[x.RSI] == MAP, "lookup map argument")
        require(mm.regs[x.RDX] == case.base, "lookup token argument")
        out = mm.regs[x.RDI]
        mem.write(out, 8, case.lk_value)
        mem.write(out + 8, 1, case.lk_tag)
        fix.calls.append("lookup")

    def fmt(mm):
        require(mm.regs[x.RSI] == TEMPLATE, "format template")
        args = mm.regs[x.RDX]
        p0, f0, p1, f1 = (mem.read(args + 8 * i, 8) for i in range(4))
        require(f0 == CHAR_FMT and f1 == U64_FMT, "format callbacks")
        require(p0 in (AT_CHAR, HASH_CHAR), "format character argument")
        text = (chr(mem.read(p0, 4)) + str(mem.read(p1, 8))).encode()
        ptr = alloc_bytes(text)
        out = mm.regs[x.RDI]
        mem.write(out, 8, len(text) + 16)
        mem.write(out + 8, 8, ptr)
        mem.write(out + 16, 8, len(text))
        fix.strings[ptr] = (text, len(text) + 16)
        fix.calls.append("format")

    def alloc(mm):
        require(mm.regs[x.RDI] == 9, "allocation size")
        fix.calls.append("alloc")
        if case.alloc_fail:
            mm.regs[x.RAX] = 0
            return
        ptr = alloc_bytes(b"\0" * 9)
        fix.strings[ptr] = (None, 9)
        mm.regs[x.RAX] = ptr

    def alloc_error(mm):
        require((mm.regs[x.RDI], mm.regs[x.RSI]) == (1, 9), "allocation error arguments")
        raise x.Panicked("alloc")

    def bounds(mm):
        require(mm.regs[x.RDX] == LOC_PAIR, "bounds Location")
        raise x.Panicked("pair:%d:%d" % (mm.regs[x.RDI], mm.regs[x.RSI]))

    def unwrap(mm):
        require(mm.regs[x.RDI] == LOC_TOKEN, "unwrap Location")
        raise x.Panicked("token")

    def overflow(mm):
        require(mm.regs[x.RDI] == LOC_SUB, "overflow Location")
        raise x.Panicked("sub")

    m.slots.clear()
    m.slots.update({LOOKUP: lookup, FORMAT: fmt, ALLOC: alloc, ALLOC_ERROR: alloc_error,
                    BOUNDS: bounds, UNWRAP: unwrap, OVERFLOW: overflow})


def lay_out(m, case):
    mem = m.memory
    mem.reset(0x110000)
    # Pair record for the selected index; other indices are never read.
    pairs = (PAIR_AT - (case.pair << 5)) & MAX if case.pair < case.npairs else PAIR_AT
    mem.write(META + 0x08, 8, pairs)
    mem.write(META + 0x10, 8, case.npairs)
    if case.pair < case.npairs:
        mem.write(PAIR_AT, 8, case.base)
        mem.write(PAIR_AT + 8, 8, case.quote)
    low = min(case.base, case.quote)
    tokens = (TOKEN_AT - low * 0x158) & MAX
    mem.write(META + 0x20, 8, tokens)
    mem.write(META + 0x28, 8, case.ntokens)
    for t, (b48, b49) in token_bytes(case).items():
        if t < case.ntokens:
            at = TOKEN_AT + (t - low) * 0x158
            mem.write(at + 0x48, 1, b48)
            mem.write(at + 0x49, 1, b49)
    s = STATE
    if case.kind == 0:
        mem.write(s + 0x00, 8, case.extra_a)
        mem.write(s + 0x08, 1, case.extra_b)
        mem.write(s + 0x10, 8, case.pair)
        mem.write(s + 0x18, 8, case.lots)
        mem.write(s + 0x20, 8, case.secs)
        mem.write(s + 0x28, 8, case.price)
        mem.write(s + 0x30, 8, case.flags)
        mem.write(s + 0x38, 8, case.stamp)
        mem.put_bytes(s + 0x40, USER)
    else:
        mem.write(s + 0x00, 8, case.pair)
        mem.write(s + 0x08, 8, case.lots)
        mem.write(s + 0x10, 8, case.secs)
        mem.write(s + 0x18, 8, case.price)
        mem.write(s + 0x20, 8, case.flags)
        mem.write(s + 0x28, 8, case.stamp)
        mem.write(s + 0x30, 8, case.extra_a)
        mem.write(s + 0x38, 8, case.extra_b)
        mem.write(s + 0x40, 8, 1)
        mem.put_bytes(s + 0x54, USER)


def interpret(m, case):
    fix = Fixture(case)
    install(m, fix)
    lay_out(m, case)
    before = m.memory.bytes_at(STATE, 0x70) + m.memory.bytes_at(META, 0x50)
    entry = TRIGGER if case.kind == 0 else RUNNING
    try:
        result = m.run(entry, {x.RDI: OUT, x.RSI: STATE, x.RDX: META})
    except x.Panicked as exc:
        return ("panic", str(exc)), fix
    require(result == OUT, "return value")
    require(m.memory.bytes_at(STATE, 0x70) + m.memory.bytes_at(META, 0x50) == before, "inputs changed")
    return ("ok", m.memory.bytes_at(OUT, 0x80)), fix


def decode_out(raw, fix, kind):
    q = lambda off: int.from_bytes(raw[off:off + 8], "little")
    cap, ptr, length = q(0x10), q(0x18), q(0x20)
    text, want_cap = fix.strings[ptr]
    if text is None:  # first-pair branch: copied from .rodata into the 9-byte allocation
        text = fix.machine.memory.bytes_at(ptr, 9)
    require(cap == want_cap and length == len(text), "string header")
    fields = {"name": text.decode(), "opt_tag": q(0x00), "opt_value": b2f(q(0x08)),
              "size": b2f(q(0x38)), "minutes": q(0x50), "stamp": q(0x58)}
    require(raw[0x60:0x74] == USER, "user bytes")
    flags = raw[0x74:0x77]
    fields["flags"] = flags  # compared after reordering below
    if kind == 0:
        fields["trigger"] = (b2f(q(0x28)), raw[0x30])
        require(raw[0x40:0x50] == bytes(16), "zero executed fields")
        unwritten = list(range(0x31, 0x38)) + [0x77]
    else:
        fields["trigger"] = None
        require(raw[0x30] == 2, "running trigger tag")
        fields["executed_size"] = b2f(q(0x40))
        fields["executed_notional"] = b2f(q(0x48))
        unwritten = list(range(0x28, 0x30)) + list(range(0x31, 0x38)) + [0x77]
    require(all(raw[i] == x.STACK_MARK for i in unwritten), "unexpected write to padding")
    return fields


def same(a, b):
    if isinstance(a, float) or isinstance(b, float):
        return f2b(a) == f2b(b)
    if isinstance(a, tuple):
        return len(a) == len(b) and all(same(p, q) for p, q in zip(a, b))
    return a == b


def compare(case, native, fix, tables_):
    want_kind, want = spec(case, *tables_)
    if native[0] == "panic":
        got = native[1]
        if want_kind != "panic":
            return False, "native panic %s, spec ok" % got
        label = want[0] if want[0] != "pair" else "pair:%d:%d" % (want[1], want[2])
        return got == label, got
    if want_kind != "ok":
        return False, "native ok, spec %s" % (want,)
    got = decode_out(native[1], fix, case.kind)
    flags = case.flags.to_bytes(8, "little")
    got_flags = got.pop("flags")
    require(got_flags == bytes([flags[2], flags[0], flags[1]]), "flag byte order")
    want = dict(want)
    want.pop("flags")
    for key, value in want.items():
        if not same(got.get(key), value):
            return False, "%s: native %r spec %r" % (key, got.get(key), value)
    return True, got


# ----------------------------------------------------------------- case streams

def interesting_u64(rng):
    return rng.choice([0, 1, 2, 9, 10, 99, 100, 12345, 99_999_999, E8, E8 + 1, (1 << 53) - 1,
                       1 << 53, (1 << 53) + 1, (1 << 63) - 1, 1 << 63, MAX - E8, MAX - E8 + 1,
                       MAX - 1, MAX, rng.getrandbits(64), rng.getrandbits(32), rng.getrandbits(53)])


def interesting_secs(rng):
    minutes = rng.choice([0, 1, 5, 30, 1440, 10080, 10081, rng.randrange(5, 10081)])
    special = [float(minutes * 60), 0.0, -0.0, -1.0, 0.0004, 0.0005, 0.0015, 0.4999999, 59.9999,
               59.99999999, 60.0, 1e15, 1.8446744073709552e16, 1.8446744073709553e16, 2.0 ** 70,
               1e306, float("inf"), float("-inf"), float("nan"), -1e300,
               b2f(rng.getrandbits(64))]
    return f2b(rng.choice(special))


def edge_cases():
    base = dict(kind=0, pair=7, npairs=10, base=3, quote=4, ntokens=8, base_sz=2, quote_wei=8,
                lk_tag=2, lk_value=0, lots=12345, secs=f2b(1800.0), price=0, extra_a=0, extra_b=0,
                stamp=1_700_000_000_000, flags=0x0000000000010100)
    out = []
    for kind in (0, 1):
        for change in [{}, {"pair": 0}, {"pair": 0, "alloc_fail": True}, {"pair": 9},
                       {"pair": 10}, {"pair": MAX, "npairs": MAX}, {"pair": E8 - 1, "npairs": E8},
                       {"pair": E8, "npairs": E8 + 1}, {"pair": MAX - 1, "npairs": MAX},
                       {"lk_tag": 0, "lk_value": 5}, {"lk_tag": 1, "lk_value": 5},
                       {"lk_tag": 1, "lk_value": MAX // 10}, {"lk_tag": 1, "lk_value": (MAX - E8) // 10},
                       {"lk_tag": 0, "lk_value": (MAX - E8) // 10 + 1}, {"lk_tag": 3},
                       {"lk_tag": 255, "pair": 0}, {"lots": 0}, {"lots": 0, "base": 8},
                       {"base": 8}, {"quote": 8}, {"quote_wei": 1}, {"quote_wei": 2},
                       {"base_sz": 255, "quote_wei": 255}, {"base_sz": 0, "quote_wei": 255},
                       {"price": 1}, {"price": MAX}, {"price": 5, "quote": 8},
                       {"extra_a": 777, "extra_b": 1}, {"extra_a": MAX, "extra_b": MAX},
                       {"secs": f2b(300.0)}, {"secs": f2b(604800.0)}, {"secs": f2b(float("nan"))},
                       {"secs": f2b(float("inf"))}, {"secs": f2b(-5.0)}, {"secs": f2b(2.0 ** 61)},
                       {"secs": f2b(1.8446744073709552e16)}, {"secs": f2b(0.0005)},
                       {"base": 3, "quote": 3, "base_sz": 2, "quote_wei": 2},
                       {"base": 3, "quote": 3, "base_sz": 5, "quote_wei": 5, "lots": 7}]:
            values = dict(base, kind=kind)
            values.update(change)
            if kind == 0:
                values["extra_b"] = min(values["extra_b"], 1)  # the producer masks the flag to one bit
            out.append(Case(**values))
    return out


def random_cases(count, seed):
    """Two thirds respect the metadata invariants; the rest probe every failure."""
    rng = random.Random(seed)
    for i in range(count):
        kind = i & 1
        valid = rng.randrange(3) != 0
        npairs = rng.choice([1, 2, 5, 64, E8, E8 + 5, MAX])
        if valid:
            pair = rng.choice([0, 1, npairs - 1, rng.randrange(npairs), E8 - 1 if npairs >= E8 else 0,
                               E8 if npairs > E8 else 0])
        else:
            pair = rng.choice([0, 1, npairs - 1, npairs, rng.randrange(npairs), MAX])
        ntokens = rng.choice([1, 2, 5, 40, 300])
        if valid:
            base, quote = rng.randrange(ntokens), rng.randrange(ntokens)
            base_sz = rng.choice([0, 1, 2, 3, 5, 8, 9, 22, 23, 25, 30, rng.randrange(256)])
            quote_wei = min(255, base_sz + rng.choice([0, 0, 1, 2, 6, 8, 20, rng.randrange(256)]))
            if base == quote:
                quote_wei = base_sz = rng.choice([base_sz, quote_wei])
        else:
            base = rng.randrange(ntokens + 2)
            quote = rng.choice([base, max(0, base - 1), base + 1, rng.randrange(ntokens + 2)])
            base_sz = rng.choice([0, 1, 2, 3, 5, 8, 9, 22, 23, 25, 30, 255, rng.randrange(256)])
            quote_wei = rng.choice([base_sz, base_sz + rng.randrange(0, 10), 8, 6, 0, 255,
                                    rng.randrange(256)]) & 0xFF
        lk_tag = rng.choice([0, 1, 2, 2, 2, 2, 3, 255])
        yield Case(kind=kind, pair=pair, npairs=npairs, base=base, quote=quote, ntokens=ntokens,
                   base_sz=base_sz, quote_wei=quote_wei, lk_tag=lk_tag, lk_value=interesting_u64(rng),
                   lots=interesting_u64(rng), secs=interesting_secs(rng), price=interesting_u64(rng),
                   extra_a=interesting_u64(rng), extra_b=rng.choice([0, 1, 2, 255, interesting_u64(rng)])
                   if kind else rng.choice([0, 1]),
                   stamp=rng.choice([0, 1, 1_700_000_000_000, MAX]), flags=rng.getrandbits(24))


def vector_line(case, verdict):
    cols = case.row()
    if verdict[0] == "panic":
        return "\t".join(cols + ["panic", verdict[1]])
    f = verdict[1]
    trig = "-" if f["trigger"] is None else "%016x:%d" % (f2b(f["trigger"][0]), f["trigger"][1])
    extra = "-" if case.kind == 0 else "%016x:%016x" % (f2b(f["executed_size"]), f2b(f["executed_notional"]))
    value = "%016x" % f2b(f["opt_value"]) if f["opt_tag"] else "-"
    return "\t".join(cols + ["ok", f["name"], "%d" % f["opt_tag"], value, "%016x" % f2b(f["size"]),
                             trig, extra, "%d" % f["minutes"]])


def run_all(image, tables_, count, seed):
    m = machine_for(image)
    lines, outcomes, branch = [], Counter(), Counter()
    cases = edge_cases() + list(random_cases(count, seed))
    results = []
    for case in cases:
        native, fix = interpret(m, case)
        fix.machine = m
        ok, info = compare(case, native, fix, tables_)
        require(ok, "mismatch for %s: %s" % (case.row(), info))
        verdict = ("panic", native[1]) if native[0] == "panic" else ("ok", info)
        results.append(verdict)
        outcomes["%s:%s" % ("trigger" if case.kind == 0 else "running",
                            verdict[0] if verdict[0] == "ok" else verdict[1].split(":")[0])] += 1
        if not case.alloc_fail:
            lines.append(vector_line(case, verdict))
    return m, cases, results, lines, outcomes


def coverage(image, m):
    report = {}
    for start in (TRIGGER, RUNNING, ROUND):
        rows = x.decode_range(image, start, FDE[start])
        addrs = [r.va for r in rows]
        seen = [a for a in addrs if a in m.seen]
        report[hex(start)] = {"instructions": len(addrs), "reached": len(seen),
                              "unreached": [hex(a) for a in addrs if a not in m.seen]}
    return report


MUTATIONS = [
    # (byte VA, replacement): each must change at least one interpreted result.
    (0x2a80d55, 0x03),  # trigger: lookup tag threshold 2 -> 3
    (0x2a80d59, 0x0b),  # trigger: outcome multiplier 10 -> 11
    (0x2a80daf, 0x01),  # trigger: '@' bound 1e8 -> 1e8+1
    (0x2a80e78, 0x49),  # trigger: size reads token +0x49 instead of +0x48
    (0x2a80ea3, 0x59),  # trigger: size divsd -> mulsd
    (0x2a80eb4, 0x58),  # trigger: seconds mulsd 1000 -> addsd
    (0x2a80f3a, 0x48),  # trigger: price reads quote +0x48 instead of +0x49
    (0x2a80f45, 0x49),  # trigger: price subtracts base +0x49 instead of +0x48
    (0x2a80f47, 0x83),  # trigger: jb -> jae on the decimal borrow
    (0x2a80f66, 0x94),  # trigger: setne -> sete for the price tag
    (0x2a81007, 0xe1),  # trigger: minutes multiplier register
    (0x2a81043, 0x40),  # trigger: size stored at +0x40
    (0x2a8106c, 0x08),  # trigger: trigger price stored at +0x08
    (0x2a815f8, 0x01),  # running: lookup tag threshold 2 -> 1
    (0x2a81652, 0x01),  # running: '@' bound 1e8 -> 1e8+1
    (0x2a81769, 0x75),  # running: executed-size zero branch inverted
    (0x2a8188f, 0x59),  # running: price divsd -> mulsd
    (0x2a81920, 0x59),  # running: notional divsd -> mulsd
    (0x2a81999, 0x50),  # running: stamp stored at +0x50
    (0x2a8199d, 0x03),  # running: trigger tag byte 2 -> 3
]


def controls(image, tables_, cases, results):
    rejected = []
    for at, value in MUTATIONS:
        original = blob_at(image, at, 1)[0]
        if original == value:
            raise SystemExit("verify: mutation at %#x does not change the byte" % at)
        m = machine_for(image, {at: value})
        hit = None
        for i, case in enumerate(cases):
            try:
                native, fix = interpret(m, case)
                fix.machine = m
                ok, info = compare(case, native, fix, tables_)
            except (SystemExit, x.Halt, x.EvidenceError, KeyError, ValueError, UnicodeDecodeError) as exc:
                ok, info = False, "%s: %s" % (type(exc).__name__, exc)
            if not ok:
                hit = {"at": hex(at), "from": original, "to": value, "case": i, "detail": str(info)[:120]}
                break
        require(hit is not None, "mutation undetected at %#x" % at)
        rejected.append(hit)
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true", help="rewrite records.json and the vector file")
    parser.add_argument("--count", type=int, default=2000)
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    size_table, price_table, table_facts = tables(image)
    facts = static_checks(image)
    facts["tables"] = table_facts
    m, cases, results, lines, outcomes = run_all(image, (size_table, price_table), args.count, 0x2a80cb0)
    facts["coverage"] = coverage(image, m)
    facts["cases"] = len(cases)
    facts["outcomes"] = dict(sorted(outcomes.items()))
    facts["controls"] = controls(image, (size_table, price_table), cases, results)
    header = "\t".join(list(Case.FIELDS) + ["result", "name_or_panic", "opt_tag", "opt_value", "size",
                                            "trigger", "executed", "minutes"])
    text = header + "\n" + "\n".join(lines) + "\n"
    facts["vectors"] = {"rows": len(lines), "sha256": hashlib.sha256(text.encode()).hexdigest()}
    facts["target_sha256"] = TARGET
    facts["captured_binary_executed"] = False
    record = json.dumps(facts, indent=1, sort_keys=True) + "\n"
    if args.save:
        VECTORS.write_text(text)
        RECORDS.write_text(record)
    require(VECTORS.read_text() == text, "vector file differs from the interpreted results")
    require(RECORDS.read_text() == record, "records.json differs")
    print("cases", len(cases), dict(sorted(outcomes.items())))
    print("coverage", facts["coverage"])
    print("controls", len(facts["controls"]), "mutations rejected; vectors", len(lines))


if __name__ == "__main__":
    main()
