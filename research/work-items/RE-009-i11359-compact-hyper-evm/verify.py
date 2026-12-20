#!/usr/bin/env python3
"""Bind the hl-node reader of Exchange root slot 31 (hyper_evm) to pinned node #115 bytes.

Static analysis and offline x86-64 interpretation only (Python stdlib plus
repo-local tools/x86_115.py, tools/abci_hash_slots_115.py, and
tools/freeze_snapshot_115.py; no third-party Python packages required):
- authenticates artifacts/node/115/hl-node (SHA-256), binds slot 31 via
  tools/abci_hash_slots_115.py (Exchange +0x1108, 0x26d8 B, desc 0x64a8520),
  and verifies exact .eh_frame FDE ranges across the hyper_evm graph;
- verifies all descriptors via R_X86_64_RELATIVE relocations, the option tag
  tuples (0x648e5d8, 0x648e5e8), the 5-arm Tx jump table 0x7bec2c in 0x3ef3bd0,
  and the static descriptors of the 2048-byte array helper 0x3716040;
- executes #115 0x566fe80 + 0x566ff20 end-to-end in tools/x86_115.py across
  all 15 children (sealed empty, fully populated ring arms, tree-backed maps
  including height-1 multi-node B-tree, unread-gap invariance, and 7 negative
  controls proving uninitialized OnceLock states invoke the native lazy hash
  initializers 0x43ccd70 and 0x43504c1/0x43503e6/0x435042f/0x4350553/0x435050a);
- binds all Rust constants and slot-31 wiring in
  src/hl-node/src/checkpoint_root/hyper_evm.rs and checkpoint_root.rs;
- rejects 34/34 mutation controls (10 relocation, 12 executed ELF, 12 Rust).

With --cargo it also runs the hl-node checkpoint_hyper_evm and checkpoint_root
tests. The target binary is never executed natively.
"""

import argparse
import hashlib
import re
import struct
import subprocess
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import abci_hash_slots_115 as slots_115  # noqa: E402
import x86_115 as X  # noqa: E402
from freeze_snapshot_115 import read_va  # noqa: E402

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
RUST_HYPER_EVM = ROOT / "src/hl-node/src/checkpoint_root/hyper_evm.rs"
RUST_ROOT = ROOT / "src/hl-node/src/checkpoint_root.rs"

H = X.HEAP_BASE
UNCREATED = 0x8000000000000001
ALLOC_SLOT = 0x64DF480
OOM_SLOT = 0x64DF498
FREE_SLOT = 0x64DF4A0
MEMCPY_SLOT = 0x64DF508
GROW_SLOT = 0x64E4D40
DROP_FN = 0x41C70D0

# Exact .eh_frame FDE half-open [start, end) bounds verified against #115.
FDE_RANGES = {
    0x566FE80: 0x566FF1C,  # hyper_evm create (15 children, 0x168 B)
    0x566FF20: 0x5670341,  # hyper_evm visit (15-child loop)
    0x52090B0: 0x52090FD,  # [0] state create
    0x5209100: 0x520925A,  # [0] state visit
    0x4D3E4A0: 0x4D3E4ED,  # [0.0] Option<Triple> create
    0x4D3E890: 0x4D3E9A2,  # [0.0] Option<Triple> visit
    0x3916870: 0x39168C1,  # [0.0.0] Triple create
    0x39168D0: 0x3916955,  # [0.0.0] Triple visit
    0x3714D00: 0x3714D51,  # LtHash record create
    0x3714D60: 0x3714DEC,  # LtHash record visit
    0x3715FF0: 0x371603D,  # 2048B array create
    0x3716040: 0x3716277,  # 2048B array visit (RE-009-node115-abci-root-array2048)
    0x4D9DB00: 0x4D9DB51,  # [0.1] & [9] map create
    0x4DA08E0: 0x4DA0C97,  # [0.1] B256->B256 map visit
    0x513EE80: 0x513F0A5,  # [0.1] B256->B256 tree iterator
    0x4305840: 0x4305846,  # [1] SealedHeader leaf create thunk
    0x4305850: 0x4305955,  # [1] SealedHeader cached leaf visit
    0x43CCD70: 0x43CCDB7,  # [1] SealedHeader lazy OnceLock slow path
    0x43CA200: 0x43CA251,  # [2],[3] block queue create
    0x43CA260: 0x43CA2F3,  # [2],[3] block queue visit
    0x43056C0: 0x430570D,  # [2.0] tx-map group create
    0x4305710: 0x4305775,  # [2.0] tx-map group visit
    0x3C4D910: 0x3C4D961,  # [2.0.0] Address->Vec<Tx> map create
    0x3C53740: 0x3C53AF7,  # [2.0.0] Address->Vec<Tx> map visit
    0x37C3960: 0x37C3B7A,  # [2.0.0] Address->Vec<Tx> tree iterator
    0x3D66DE0: 0x3D66E2D,  # [2.0.0.1] Vec<0x160B> create
    0x3D679D0: 0x3D67B68,  # [2.0.0.1] Vec<0x160B> visit
    0x3D3BC00: 0x3D3BC4D,  # Tx row create
    0x3D3BCC0: 0x3D3BD25,  # Tx row visit (Time + Tx enum)
    0x43087B0: 0x43087B6,  # Tx enum leaf create thunk
    0x43087C0: 0x430888A,  # Tx enum leaf visit
    0x3EF3BD0: 0x3EF3CBB,  # Tx 5-arm cache selector (jump table 0x7bec2c)
    0x46F4510: 0x46F455D,  # [2.1] reversed qword pair create
    0x46F4560: 0x46F4611,  # [2.1] reversed qword pair visit
    0x45129B0: 0x45129FD,  # [2.2] & [6.5] Option create
    0x45141F0: 0x4514262,  # [2.2] Option<SealedHeader> visit (tag 2 = None)
    0x5AB9DC0: 0x5AB9E0D,  # [5],[6] Vec create
    0x5ABA2A0: 0x5ABA4B3,  # [5] Vec<(B256, Address)> visit
    0x37C29D0: 0x37C2A1D,  # [5] elem create
    0x37C2A20: 0x37C2A85,  # [5] elem visit
    0x5ABA4C0: 0x5ABA6D3,  # [6] Vec<0xc0B> visit
    0x37BECE0: 0x37BED3D,  # [6],[12] 0xc0B event record create
    0x37BED40: 0x37BEE61,  # [6],[12] 0xc0B event record visit (6 lanes)
    0x4514B70: 0x4514BE3,  # [6.5] Option<0x58B> visit (qword == 0 -> None)
    0x44FE290: 0x44FE2E9,  # [6.5.0] 0x58B payload create
    0x44FE2F0: 0x44FE3E2,  # [6.5.0] 0x58B payload visit (5 lanes)
    0x141BEC0: 0x141BEC6,  # Bytes create thunk
    0x141BED0: 0x141BEF3,  # Bytes visit (-> 0x141a8c0)
    0x141A8C0: 0x141A9F7,  # LE64-length + raw bytes writer
    0x5330220: 0x533026D,  # [8] BTreeSet<(u8, u64)> create
    0x53306B0: 0x5330B15,  # [8] BTreeSet<(u8, u64)> visit
    0x586A060: 0x586A0AD,  # [8] (u8, u64) elem create
    0x586A0B0: 0x586A156,  # [8] (u8, u64) elem visit
    0x4DA2E60: 0x4DA3217,  # [9] Address->qword-and-unit map visit
    0x5133940: 0x5133B54,  # [9] Address->qword-and-unit tree iterator
    0x43C6A00: 0x43C6A4D,  # [9] qword-and-unit create
    0x43C6A50: 0x43C6AB5,  # [9] qword-and-unit visit
    0x430B920: 0x430B92C,  # unit zero-byte visitor
    0x41AD060: 0x41AD066,  # unit create thunk
    0x141B7B0: 0x141B7B6,  # [11] 32B leaf create thunk
    0x141B7C0: 0x141B886,  # [11] 32B raw leaf visit
    0x57B9920: 0x57B996D,  # [12] VecDeque<0xc0B> create
    0x57B9C00: 0x57B9E96,  # [12] VecDeque<0xc0B> visit
    0x4D3E540: 0x4D3E58D,  # [13] Option<u64> create
    0x4D3EBE0: 0x4D3ECF2,  # [13] Option<u64> visit
    0x14199B0: 0x1419A59,  # qword leaf writer
    0x141B3C0: 0x141B469,  # qword leaf writer (pair [1])
    0x1419C90: 0x1419D36,  # 4-byte leaf writer
    0x1419620: 0x14196CB,  # 1-byte leaf writer
    0x1419D40: 0x1419DEB,  # bool byte leaf writer
    0x141B530: 0x141B5F6,  # 32-byte leaf writer
    0x141B9B0: 0x141BA72,  # 20-byte Address leaf writer
    0x3D5E950: 0x3D5E956,  # clock thunk -> 0x141b1e0
    0x141B1E0: 0x141B3A3,  # PackedDateTime leaf writer
    0x41AE280: 0x41AE3DB,  # 2-lane runner
    0x41ADC70: 0x41ADE81,  # 3-lane runner
    0x41AD070: 0x41AD3BF,  # 5-lane runner
    0x41ADE90: 0x41AE279,  # 6-lane runner
    0x4E1BEA0: 0x4E1C06A,  # 3-lane runner (maps [0.1], [9])
}

# Descriptor table: va -> (drop, size, align, visit, create).
DESCRIPTORS = {
    0x64A8520: (0x5635BB0, 0x26D8, 8, 0x566FF20, 0x566FE80),  # slot 31 hyper_evm
    0x64AB728: (0x56359D0, 0x1B40, 8, 0x5209100, 0x52090B0),  # [0] state
    0x646ECB0: (0x0, 0x810, 8, 0x3714D60, 0x3714D00),         # LtHash record
    0x64652C8: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # LtHash trailing qword
    0x6469120: (0x0, 0x800, 1, 0x3716040, 0x3715FF0),         # LtHash 2048B array
    0x647AD28: (0x0, 0x1, 1, 0x1419620, 0x14193F0),           # array byte leaf
    0x6488138: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # array length leaf
    0x649C998: (0x0, 0x20, 8, 0x141B7C0, 0x141B7B0),          # [0.1] B256 key
    0x649C9C0: (0x0, 0x20, 1, 0x141B530, 0x141B520),          # [0.1] B256 value
    0x649A6F0: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # [0.1] & [9] count
    0x64AB750: (0x5635980, 0x378, 8, 0x4305850, 0x4305840),   # [1] SealedHeader
    0x64AB778: (0x5638A00, 0x3B0, 8, 0x43CA260, 0x43CA200),   # [2],[3] block queue
    0x6487CB8: (0x4355CD0, 0x28, 8, 0x4305710, 0x43056C0),    # [2.0] tx-map + qword
    0x6484830: (0x4231C20, 0x20, 8, 0x3C53740, 0x3C4D910),    # [2.0.0] Address->Vec<Tx>
    0x6477070: (0x0, 0x14, 1, 0x141B9B0, 0x141B9A0),          # Address key
    0x6477098: (0x3CEF090, 0x18, 8, 0x3D679D0, 0x3D66DE0),    # Vec<0x160B>
    0x647A060: (0x3D95580, 0x160, 16, 0x3D3BCC0, 0x3D3BC00),  # Tx row
    0x64798B0: (0x0, 0xC, 4, 0x3D5E950, 0x3D5E820),           # Tx clock
    0x6479900: (0x3D59810, 0x150, 16, 0x43087C0, 0x43087B0),  # Tx 5-arm enum
    0x6479F20: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # Vec len
    0x6473FF8: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # map count / qword
    0x6482968: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # [2.0.1] qword
    0x6487CE0: (0x0, 0x10, 8, 0x46F4560, 0x46F4510),          # [2.1] reversed pair
    0x6487D08: (0x4357500, 0x378, 8, 0x45141F0, 0x45129B0),   # [2.2] Option<SealedHeader>
    0x648EB98: (0x4534290, 0x378, 8, 0x4305850, 0x4305840),   # [2.2.0] SealedHeader
    0x648E1F0: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # Option tag qword
    0x64A8458: (0x0, 0x1, 1, 0x1419D40, 0x14193F0),           # [4,7,10,14] bool
    0x64AB7A0: (0x5644420, 0x18, 8, 0x5ABA2A0, 0x5AB9DC0),    # [5] Vec<(B256, Address)>
    0x64BB300: (0x0, 0x38, 8, 0x37C2A20, 0x37C29D0),          # [5] elem
    0x646A998: (0x0, 0x20, 8, 0x141B7C0, 0x141B7B0),          # 32B field
    0x646A970: (0x0, 0x14, 1, 0x141B9B0, 0x141B9A0),          # Address field
    0x64AB7C8: (0x5641F90, 0x18, 8, 0x5ABA4C0, 0x5AB9DC0),    # [6] Vec<0xc0B>
    0x64BB328: (0x5B24640, 0xC0, 8, 0x37BED40, 0x37BECE0),    # [6] elem
    0x64B02E8: (0x57E4080, 0xC0, 8, 0x37BED40, 0x37BECE0),    # [12] elem
    0x646A948: (0x0, 0x8, 8, 0x4302E70, 0x4302E60),           # qword thunk
    0x646A9C0: (0x38FF030, 0x58, 8, 0x4514B70, 0x45129B0),    # [6.5] Option<0x58B>
    0x648EDF0: (0x4534DE0, 0x58, 8, 0x44FE2F0, 0x44FE290),    # [6.5.0] 0x58B payload
    0x648DD80: (0x0, 0x20, 1, 0x141B530, 0x141B520),          # 32B
    0x648A248: (0x0, 0x4, 4, 0x43D5B50, 0x43D5B40),           # 4B thunk
    0x648CB38: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # 8B
    0x6488520: (0x0, 0x8, 8, 0x44E99F0, 0x44E99E0),           # 8B thunk
    0x648DDA8: (0x44E1AB0, 0x20, 8, 0x141BED0, 0x141BEC0),    # Bytes
    0x64AB7F0: (0x5640C90, 0x18, 8, 0x53306B0, 0x5330220),    # [8] BTreeSet<(u8, u64)>
    0x64A4788: (0x0, 0x10, 8, 0x586A0B0, 0x586A060),          # [8] elem
    0x64A8728: (0x5643B50, 0x20, 8, 0x4DA2E60, 0x4D9DB00),    # [9] wei map
    0x649A790: (0x0, 0x14, 1, 0x41F8050, 0x43025F0),          # [9] Address thunk
    0x649CBA0: (0x0, 0x8, 8, 0x43C6A50, 0x43C6A00),           # [9] qword-and-unit
    0x6487B08: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # [9] qword
    0x6487B30: (0x0, 0x0, 1, 0x430B920, 0x41AD060),           # [9] unit
    0x64AB818: (0x0, 0x20, 8, 0x141B7C0, 0x141B7B0),          # [11] 32B raw leaf
    0x64AB840: (0x5623D30, 0x20, 8, 0x57B9C00, 0x57B9920),    # [12] VecDeque<0xc0B>
    0x64A8340: (0x0, 0x10, 8, 0x4D3EBE0, 0x4D3E540),          # [13] Option<u64>
}

# Exact #115 jump table 0x7bec2c targets for 0x3ef3bd0 (tags 0..=4) -> (arm_va, cache_off, slow_init_va).
TX_ARMS = {
    0: (0x3EF3BE4, 0x0E8, 0x43504C1),
    1: (0x3EF3C76, 0x0F8, 0x43503E6),
    2: (0x3EF3C24, 0x108, 0x435042F),
    3: (0x3EF3C4D, 0x128, 0x4350553),
    4: (0x3EF3BFB, 0x118, 0x435050A),
}

REAL_EXEC_FNS = frozenset(
    set(FDE_RANGES)
    - {
        0x3716040,  # 2048B array helper uses SSE2 paddq (verified statically + RE-009-node115-abci-root-array2048)
        0x43CCD70,  # SealedHeader lazy slow path (hooked as negative control)
        0x4305840, 0x43087B0, 0x141BEC0, 0x141B7B0, 0x41AD060,  # leaf create thunks
    }
    | {0x4302E70, 0x43D5B50, 0x44E99F0, 0x41F8050}
)

LEAF_CREATES = {
    0x14196D0, 0x14193F0, 0x141B7B0, 0x141B520, 0x141B9A0, 0x141BEC0,
    0x141A020, 0x3D5E820, 0x4305840, 0x43087B0, 0x43025F0, 0x4302E60,
    0x43D5B40, 0x44E99E0, 0x41AD060,
}

GOT_SLOTS = [
    ALLOC_SLOT, OOM_SLOT, FREE_SLOT, MEMCPY_SLOT, GROW_SLOT,
    0x64DF4A8, 0x64DF4E8, 0x64DF4F8, 0x64DF528, 0x64DF530, 0x64DF538,
    0x64DF540, 0x64DF550, 0x64DF560, 0x64DF5A0, 0x64DF5D0, 0x64DF600,
    0x64E4D48, 0x64E4D50,
    0x648E5D8, 0x648E5E0, 0x648E5E8, 0x648E5F0,
]


def packed_clock_bytes(raw12):
    date, secs, frac = struct.unpack("<iII", raw12)
    year = date >> 13
    ordinal = (date >> 4) & 0x1FF
    y = year - 1
    days = 0
    if year <= 0:
        cycles = (1 - year) // 400 + 1
        y += cycles * 400
        days -= cycles * 146_097
    hundreds = y // 100
    days += ordinal + ((y * 1461) >> 2) - hundreds + (hundreds >> 2) - 719_163
    return struct.pack("<qI", days * 86_400 + secs, frac)


def check_binary_static(xi, rel):
    """Verify slot 31 binding, FDE bounds, descriptors, option tuples, Tx table, 0x3716040."""
    fails = []

    def expect(cond, msg):
        if not cond:
            fails.append(msg)

    slot31 = slots_115.bind(xi.blob)["slots"][31]
    expect(
        slot31["slot"] == 31
        and slot31["box_field"] == "0x1108"
        and slot31["vtable"] == "0x64a8520"
        and slot31["type_size"] == 0x26D8
        and slot31["method_0"] == "0x566ff20"
        and slot31["method_1"] == "0x566fe80",
        f"slot 31 binding mismatch: {slot31}",
    )

    for va, want_end in FDE_RANGES.items():
        s, e = xi.exact_fde(va)
        expect((s, e) == (va, want_end), f"FDE {va:#x}: [{s:#x}, {e:#x}) != [{va:#x}, {want_end:#x})")

    for desc, (drop, size, align, visit, create) in DESCRIPTORS.items():
        got_drop = rel.get(desc, int.from_bytes(read_va(xi.blob, desc, 8), "little"))
        got_size = int.from_bytes(read_va(xi.blob, desc + 8, 8), "little")
        got_align = int.from_bytes(read_va(xi.blob, desc + 16, 8), "little")
        expect(got_drop == drop, f"desc {desc:#x} drop {got_drop:#x} != {drop:#x}")
        expect(got_size == size, f"desc {desc:#x} size {got_size:#x} != {size:#x}")
        expect(got_align == align, f"desc {desc:#x} align {got_align} != {align}")
        expect(rel.get(desc + 24) == visit, f"desc {desc:#x} visit {rel.get(desc + 24)} != {visit:#x}")
        expect(rel.get(desc + 32) == create, f"desc {desc:#x} create {rel.get(desc + 32)} != {create:#x}")

    # Static Option tag tuples 0x648e5d8 (1) and 0x648e5e8 (0).
    for tup, want_val in ((0x648E5D8, 1), (0x648E5E8, 0)):
        val_va = rel.get(tup)
        desc_va = rel.get(tup + 8)
        got_val = int.from_bytes(read_va(xi.blob, val_va, 8), "little") if val_va else None
        expect(got_val == want_val and desc_va == 0x648E1F0, f"option tuple {tup:#x}: {got_val}, {desc_va}")

    # 0x3ef3bd0 jump table 0x7bec2c (tags 0..=4).
    jt = 0x7BEC2C
    for tag, (want_arm, _, _) in TX_ARMS.items():
        off = struct.unpack("<i", read_va(xi.blob, jt + 4 * tag, 4))[0]
        expect(jt + off == want_arm, f"0x7bec2c[{tag}] -> {jt + off:#x} != {want_arm:#x}")

    # 0x3716040 (2048B array helper): check descriptors 0x647ad28 & 0x6488138, count 0x800, runner 0x41ae280.
    def read_code(va, n):
        o = xi.offset(va)
        return xi.blob[o:o + n]

    ins_byte = X.decode(read_code, 0x3716181)
    ins_cnt = X.decode(read_code, 0x371620E)
    ins_len_desc = X.decode(read_code, 0x3716221)
    ins_call = X.decode(read_code, 0x3716265)
    expect(ins_byte.op == "lea" and ins_byte.b[4] == 0x647AD28, "0x3716040 byte desc 0x647ad28")
    expect(ins_cnt.op == "mov" and ins_cnt.b == ("i", 0x800), "0x3716040 count 0x800")
    expect(ins_len_desc.op == "lea" and ins_len_desc.b[4] == 0x6488138, "0x3716040 len desc 0x6488138")
    expect(ins_call.op == "call" and ins_call.target == 0x41AE280, "0x3716040 2-lane runner 0x41ae280")

    return fails


def execute_hyper_evm(xi, raw_field, heap_blobs=None, patches=None):
    """Execute #115 0x566fe80 + 0x566ff20 end-to-end in tools/x86_115.py.

    Returns (ret_code, tree_or_None, steps, slow_calls).
    """
    assert len(raw_field) == 0x26D8
    rel = xi.relative()
    m = X.Machine(xi, patches)
    m.real = REAL_EXEC_FNS
    m.step_limit = 500_000
    m.memory.reset(0x300000)

    arena = [H + 0x100000]
    slow_calls = []

    def bump(size):
        p = arena[0]
        arena[0] = (p + max(size, 16) + 15) & ~15
        return p

    for s in GOT_SLOTS:
        if s in rel:
            m.memory.statics[s] = rel[s]
    for d in DESCRIPTORS:
        for off in (0, 24, 32):
            if d + off in rel:
                m.memory.statics[d + off] = rel[d + off]

    def malloc_hook(cpu):
        cpu.regs[X.RAX] = bump(cpu.regs[X.RDI])

    def free_hook(cpu):
        pass

    def oom_hook(cpu):
        raise X.Halt("oom")

    def memcpy_hook(cpu):
        dst, src, n = cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        cpu.regs[X.RAX] = dst

    def grow_vec_hook(cpu):
        # RawVec::grow_one for 16-byte (ptr, desc) elements: [cap, ptr, len].
        vec = cpu.regs[X.RDI]
        old_cap = m.memory.read(vec, 8)
        old_ptr = m.memory.read(vec + 8, 8)
        old_len = m.memory.read(vec + 16, 8)
        new_cap = max(4, old_cap * 2)
        new_ptr = bump(new_cap * 16)
        if old_len:
            m.memory.put_bytes(new_ptr, m.memory.bytes_at(old_ptr, old_len * 16))
        m.memory.write(vec, 8, new_cap)
        m.memory.write(vec + 8, 8, new_ptr)

    def leaf_extend_hook(cpu):
        # Slow-path 0x141adb0(vec, src, len) -> null (Ok).
        vec, src, n = cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]
        cap = m.memory.read(vec, 8)
        buf = m.memory.read(vec + 8, 8)
        ln = m.memory.read(vec + 16, 8)
        if ln + n > cap:
            new_cap = max(cap * 2, ln + n + 64)
            new_buf = bump(new_cap)
            if ln:
                m.memory.put_bytes(new_buf, m.memory.bytes_at(buf, ln))
            buf = new_buf
            m.memory.write(vec, 8, new_cap)
            m.memory.write(vec + 8, 8, buf)
        if n:
            m.memory.put_bytes(buf + ln, m.memory.bytes_at(src, n))
        m.memory.write(vec + 16, 8, ln + n)
        cpu.regs[X.RAX] = 0

    def drop_hook(cpu):
        tag = m.memory.read(cpu.regs[X.RDI], 8)
        assert tag == UNCREATED, f"dropped non-placeholder: {tag:#x}"

    def make_leaf_hook(cpu):
        out = cpu.regs[X.RDI]
        vec = bump(24)
        buf = bump(4096)
        m.memory.write(vec, 8, 4096)
        m.memory.write(vec + 8, 8, buf)
        m.memory.write(vec + 16, 8, 0)
        m.memory.write(out, 8, 1 << 63)
        m.memory.write(out + 8, 8, vec)
        m.memory.write(out + 16, 8, 0)
        cpu.regs[X.RAX] = out

    def array2048_hook(cpu):
        # Models 0x3716040 (verified statically + RE-009-node115-abci-root-array2048):
        # child 0 appends 2048 raw bytes; child 1 appends LE64(2048).
        src, node = cpu.regs[X.RDI], cpu.regs[X.RSI]
        assert m.memory.read(node + 16, 8) == 2
        children = m.memory.read(node + 8, 8)
        for idx, payload in ((0, m.memory.bytes_at(src, 0x800)), (1, struct.pack("<Q", 0x800))):
            ch = children + 24 * idx
            if m.memory.read(ch, 8) == UNCREATED:
                vec = bump(24)
                buf = bump(max(len(payload) + 64, 4096))
                m.memory.write(vec, 8, max(len(payload) + 64, 4096))
                m.memory.write(vec + 8, 8, buf)
                m.memory.write(vec + 16, 8, 0)
                m.memory.write(ch, 8, 1 << 63)
                m.memory.write(ch + 8, 8, vec)
                m.memory.write(ch + 16, 8, 0)
            vec = m.memory.read(ch + 8, 8)
            buf = m.memory.read(vec + 8, 8)
            ln = m.memory.read(vec + 16, 8)
            m.memory.put_bytes(buf + ln, payload)
            m.memory.write(vec + 16, 8, ln + len(payload))
        cpu.regs[X.RAX] = 4

    def make_slow_hook(va):
        def hook(cpu):
            slow_calls.append(va)
            raise X.Halt(f"lazy_slow:{va:#x}")
        return hook

    m.memory.statics[MEMCPY_SLOT] = 0x7200000000
    m.slots[rel[ALLOC_SLOT]] = malloc_hook
    m.slots[rel[FREE_SLOT]] = free_hook
    m.slots[rel[OOM_SLOT]] = oom_hook
    m.slots[0x7200000000] = memcpy_hook
    m.slots[rel[GROW_SLOT]] = grow_vec_hook
    m.slots[rel[0x64DF4A8]] = leaf_extend_hook
    m.calls[DROP_FN] = drop_hook
    m.slots[0x3716040] = array2048_hook
    for lc in LEAF_CREATES:
        m.slots[lc] = make_leaf_hook
    m.calls[0x43CCD70] = make_slow_hook(0x43CCD70)
    for _, (_, _, slow_va) in TX_ARMS.items():
        m.calls[slow_va] = make_slow_hook(slow_va)

    if heap_blobs:
        for addr, data in heap_blobs.items():
            m.memory.put_bytes(addr, data)

    field_va = H + 0x1000
    root_va = H + 0x4000
    m.memory.put_bytes(field_va, raw_field)

    assert m.run(0x566FE80, {X.RDI: root_va}) == root_va
    try:
        ret = m.run(0x566FF20, {X.RDI: field_va, X.RSI: root_va}) & 0xFF
    except X.Halt as exc:
        if str(exc).startswith("lazy_slow:"):
            return None, None, m.steps, slow_calls
        raise
    if ret != 4:
        return ret, None, m.steps, slow_calls

    def walk(node):
        w0 = m.memory.read(node, 8)
        w1 = m.memory.read(node + 8, 8)
        w2 = m.memory.read(node + 16, 8)
        if w0 == UNCREATED:
            return None
        if w0 == (1 << 63):
            buf_ptr = m.memory.read(w1 + 8, 8)
            ln = m.memory.read(w1 + 16, 8)
            return m.memory.bytes_at(buf_ptr, ln)
        rows = []
        for i in range(w2):
            child = walk(w1 + 24 * i)
            if child is not None:
                rows.append((i, child))
        return rows

    return ret, walk(root_va), m.steps, slow_calls


def p64(v):
    return struct.pack("<Q", v)


def p32(v):
    return struct.pack("<I", v)


def make_sealed_empty():
    buf = bytearray(0x26D8)
    struct.pack_into("<Q", buf, 0x1B40 + 0x300, 2)  # [1] SealedHeader ready
    struct.pack_into("<I", buf, 0x1EC8, 2)          # [2.2] Option::None
    struct.pack_into("<I", buf, 0x2278, 2)          # [3.2] Option::None
    return bytes(buf)


def spec_empty_tree():
    rec = [
        (0, p64(0)),
        (1, p64(0)),
        (2, [(0, bytes(0x800)), (1, p64(0x800))]),
    ]
    state = [
        (0, [(0, [(0, rec), (1, rec), (2, rec)]), (1, p64(1))]),
        (1, [(2, p64(0))]),
    ]
    empty_q = [
        (0, [(0, [(2, p64(0))]), (1, p64(0))]),
        (1, [(0, p64(0)), (1, p64(0))]),
        (2, [(1, p64(0))]),
    ]
    empty_vec = [(1, p64(0))]
    return [
        (0, state),
        (1, bytes(32)),
        (2, empty_q),
        (3, empty_q),
        (4, b"\x00"),
        (5, empty_vec),
        (6, empty_vec),
        (7, b"\x00"),
        (8, empty_vec),
        (9, [(2, p64(0))]),
        (10, b"\x00"),
        (11, bytes(32)),
        (12, empty_vec),
        (13, [(1, p64(0))]),
        (14, b"\x00"),
    ]


def make_event_row(q0, a1, a2, h3, a4, opt=None):
    row = bytearray(0xC0)
    row[0:32] = h3
    struct.pack_into("<Q", row, 0x20, q0)
    row[0x80:0x94] = a1
    row[0x94:0xA8] = a2
    row[0xA8:0xBC] = a4
    if opt is not None:
        b32, u4, q2, q3, ptr, ln = opt
        base = 0x28
        struct.pack_into("<Q", row, base, 1)
        struct.pack_into("<Q", row, base + 0x8, ptr)
        struct.pack_into("<Q", row, base + 0x10, ln)
        row[base + 0x20:base + 0x40] = b32
        struct.pack_into("<Q", row, base + 0x40, q2)
        struct.pack_into("<Q", row, base + 0x48, q3)
        struct.pack_into("<I", row, base + 0x50, u4)
    return bytes(row)


def make_populated_fixture(tree_maps=False):
    """Build a fully populated 0x26d8-byte hyper_evm fixture + heap blobs + independent spec."""
    buf = bytearray(make_sealed_empty())
    heap = {}

    # Unread gap noise in [0] state & [1] header prefix.
    buf[0x00:0xF8] = b"\xaa" * 0xF8
    buf[0x908:0xA00] = b"\xbb" * 0xF8
    buf[0x1210:0x1308] = b"\xcc" * 0xF8
    buf[0x1B18:0x1B20] = b"\xdd" * 8
    buf[0x1B40:0x1B40 + 0x300] = b"\xee" * 0x300

    # [0.0] Three distinct LtHash records.
    lt_spec = []
    for idx, off in enumerate((0xF8, 0xA00, 0x1308)):
        arr = bytes(((idx + 1) * 37 + j) & 0xFF for j in range(0x800))
        w0 = 0x1000000000000001 + idx * 0x111
        w1 = 0x2000000000000002 + idx * 0x222
        buf[off:off + 0x800] = arr
        struct.pack_into("<QQ", buf, off + 0x800, w0, w1)
        lt_spec.append((idx, [(0, p64(w0)), (1, p64(w1)), (2, [(0, arr), (1, p64(0x800))])]))

    # [0.1] B256 -> B256 map (3 entries: ring wrapped OR height-1 3-node B-tree).
    sk = [bytes([0x11 + i]) * 32 for i in range(3)]
    sv = [bytes([0x21 + i]) * 32 for i in range(3)]
    if not tree_maps:
        ring_va = H + 0x10000
        ring = bytearray(4 * 0x40)
        for slot, i in ((3, 0), (0, 1), (1, 2)):
            ring[slot * 0x40:slot * 0x40 + 32] = sk[i]
            ring[slot * 0x40 + 0x20:slot * 0x40 + 0x40] = sv[i]
        heap[ring_va] = bytes(ring)
        struct.pack_into("<QQQQ", buf, 0x1B20, 4, ring_va, 3, 3)
    else:
        root_va, left_va, right_va = H + 0x10000, H + 0x10400, H + 0x10800
        left = bytearray(0x2D0)
        left[0:32], left[0x160:0x180] = sk[0], sv[0]
        struct.pack_into("<QHH", left, 0x2C0, root_va, 0, 1)
        right = bytearray(0x2D0)
        right[0:32], right[0x160:0x180] = sk[2], sv[2]
        struct.pack_into("<QHH", right, 0x2C0, root_va, 1, 1)
        root = bytearray(0x2E0)
        root[0:32], root[0x160:0x180] = sk[1], sv[1]
        struct.pack_into("<QHH4xQQ", root, 0x2C0, 0, 0, 1, left_va, right_va)
        heap[root_va], heap[left_va], heap[right_va] = bytes(root), bytes(left), bytes(right)
        struct.pack_into("<QQQQ", buf, 0x1B20, 1 << 63, root_va, 1, 3)

    state_spec = [
        (0, [(0, lt_spec), (1, p64(1))]),
        (1, [(0, b"".join(sk)), (1, b"".join(sv)), (2, p64(3))]),
    ]

    # [1] SealedHeader (+0x1b40): state=2, cached hash at +0x309.
    latest_hash = b"\x33" * 32
    struct.pack_into("<Q", buf, 0x1B40 + 0x300, 2)
    buf[0x1B40 + 0x309:0x1B40 + 0x329] = latest_hash

    # [2] Queue 0 (+0x1ec8): Address -> Vec<0x160B> with 2 users (empty vec + 5 txs covering all 5 tags 0..=4).
    u0, u1 = b"\x41" * 20, b"\x42" * 20
    tx_vec_va = H + 0x12000
    tx_rows = bytearray()
    exp_clocks, exp_hashes = bytearray(), bytearray()
    tx_cases = [
        (0, 0xE8, (2000 << 13) | (60 << 4) | 0xF, 10, 100, b"\x50" * 32),
        (1, 0xF8, (1970 << 13) | (1 << 4) | 0xA, 20, 200, b"\x51" * 32),
        (2, 0x108, (1969 << 13) | (365 << 4) | 0x5, 1, 300, b"\x52" * 32),
        (3, 0x128, (2000 << 13) | (60 << 4) | 0x3, 86399, 400, b"\x53" * 32),
        (4, 0x118, (1970 << 13) | (1 << 4) | 0x1, 0, 500, b"\x54" * 32),
    ]
    for tag, coff, date, secs, frac, thash in tx_cases:
        row = bytearray(0x160)
        raw_clk = struct.pack("<iII", date, secs, frac)
        row[0:12] = raw_clk
        row[12:16] = b"\xde\xad\xbe\xef"
        struct.pack_into("<Q", row, 0x10, tag)
        row[0x10 + coff:0x10 + coff + 32] = thash
        struct.pack_into("<I", row, 0x10 + coff + 0x20, 0)  # 0 = cached
        tx_rows += row
        exp_clocks += packed_clock_bytes(raw_clk)
        exp_hashes += thash
    heap[tx_vec_va] = bytes(tx_rows)

    q0 = 0x1EC8
    if not tree_maps:
        tx_map_va = H + 0x14000
        tm = bytearray(2 * 0x30)
        tm[0:20] = u0
        tm[0x30:0x30 + 20] = u1
        struct.pack_into("<QQQ", tm, 0x30 + 0x18, 5, tx_vec_va, 5)
        heap[tx_map_va] = bytes(tm)
        struct.pack_into("<QQQQ", buf, q0 + 0x378, 2, tx_map_va, 0, 2)
    else:
        tx_node_va = H + 0x14000
        tn = bytearray(0x1F0)
        tn[0x110:0x110 + 20], tn[0x110 + 20:0x110 + 40] = u0, u1
        struct.pack_into("<QQQ", tn, 0x8 + 24, 5, tx_vec_va, 5)
        struct.pack_into("<H", tn, 0x1EE, 2)
        heap[tx_node_va] = bytes(tn)
        struct.pack_into("<QQQQ", buf, q0 + 0x378, 1 << 63, tx_node_va, 0, 2)
    struct.pack_into("<Q", buf, q0 + 0x398, 0x7777)
    struct.pack_into("<QQ", buf, q0 + 0x3A0, 0xAAAA1111, 0xBBBB2222)
    q0_hdr = b"\x66" * 32
    struct.pack_into("<I", buf, q0, 0)  # Some (tag != 2)
    struct.pack_into("<Q", buf, q0 + 0x300, 2)
    buf[q0 + 0x309:q0 + 0x329] = q0_hdr
    q0_spec = [
        (0, [
            (0, [
                (0, u0 + u1),
                (1, [(0, [(0, bytes(exp_clocks)), (1, bytes(exp_hashes))]), (1, p64(0) + p64(5))]),
                (2, p64(2)),
            ]),
            (1, p64(0x7777)),
        ]),
        (1, [(0, p64(0xBBBB2222)), (1, p64(0xAAAA1111))]),
        (2, [(0, q0_hdr), (1, p64(1))]),
    ]

    # [3] Queue 1 (+0x2278): empty map, Option::None (tag 2).
    q1 = 0x2278
    struct.pack_into("<Q", buf, q1 + 0x398, 0x8888)
    struct.pack_into("<QQ", buf, q1 + 0x3A0, 0xCCCC3333, 0xDDDD4444)
    q1_spec = [
        (0, [(0, [(2, p64(0))]), (1, p64(0x8888))]),
        (1, [(0, p64(0xDDDD4444)), (1, p64(0xCCCC3333))]),
        (2, [(1, p64(0))]),
    ]

    # [4, 7, 10, 14] bools = [1, 0, 1, 0].
    buf[0x26D0], buf[0x26D1], buf[0x26D2], buf[0x26D3] = 1, 0, 1, 0

    # [5] Vec<(B256, Address)>.
    pv_va = H + 0x16000
    pv = bytearray(b"\x99" * (2 * 0x38))
    h5_0, a5_0, h5_1, a5_1 = b"\x71" * 32, b"\x72" * 20, b"\x73" * 32, b"\x74" * 20
    pv[0:32], pv[0x20:0x34] = h5_0, a5_0
    pv[0x38:0x58], pv[0x58:0x6C] = h5_1, a5_1
    heap[pv_va] = bytes(pv)
    struct.pack_into("<QQQ", buf, 0x2628, 2, pv_va, 2)
    pv_spec = [(0, [(0, h5_0 + h5_1), (1, a5_0 + a5_1)]), (1, p64(2))]

    # [6] Vec<0xc0B>: row 0 None, row 1 Some with non-UTF-8 raw Bytes.
    ev_va, ev_bytes_va = H + 0x18000, H + 0x18400
    ev_bin = b"\xff\x00\xfe\xab"
    heap[ev_bytes_va] = ev_bin
    r6_0 = make_event_row(10, b"\x81" * 20, b"\x82" * 20, b"\x83" * 32, b"\x84" * 20, None)
    r6_1 = make_event_row(
        20, b"\x85" * 20, b"\x86" * 20, b"\x87" * 32, b"\x88" * 20,
        (b"\x89" * 32, 0x12345678, 30, 40, ev_bytes_va, len(ev_bin)),
    )
    heap[ev_va] = r6_0 + r6_1
    struct.pack_into("<QQQ", buf, 0x2640, 2, ev_va, 2)
    ev_spec = [
        (0, [
            (0, p64(10) + p64(20)),
            (1, b"\x81" * 20 + b"\x85" * 20),
            (2, b"\x82" * 20 + b"\x86" * 20),
            (3, b"\x83" * 32 + b"\x87" * 32),
            (4, b"\x84" * 20 + b"\x88" * 20),
            (5, [
                (0, [
                    (0, b"\x89" * 32),
                    (1, p32(0x12345678)),
                    (2, p64(30)),
                    (3, p64(40)),
                    (4, p64(len(ev_bin)) + ev_bin),
                ]),
                (1, p64(0) + p64(1)),
            ]),
        ]),
        (1, p64(2)),
    ]

    # [8] Height-1 3-node BTreeSet<(u8, u64)>.
    s_root_va, s_left_va, s_right_va = H + 0x1A000, H + 0x1A200, H + 0x1A400
    s_left = bytearray(b"\x55" * 0xC0)
    s_left[0] = 1
    struct.pack_into("<Q", s_left, 8, 100)
    struct.pack_into("<QHH", s_left, 0xB0, s_root_va, 0, 1)
    s_right = bytearray(b"\x66" * 0xC0)
    s_right[0] = 3
    struct.pack_into("<Q", s_right, 8, 300)
    struct.pack_into("<QHH", s_right, 0xB0, s_root_va, 1, 1)
    s_root = bytearray(b"\x77" * 0xD0)
    s_root[0] = 2
    struct.pack_into("<Q", s_root, 8, 200)
    struct.pack_into("<QHH4xQQ", s_root, 0xB0, 0, 0, 1, s_left_va, s_right_va)
    heap[s_root_va], heap[s_left_va], heap[s_right_va] = bytes(s_root), bytes(s_left), bytes(s_right)
    struct.pack_into("<QQQ", buf, 0x2698, s_root_va, 1, 3)
    set_spec = [(0, [(0, b"\x01\x02\x03"), (1, p64(100) + p64(200) + p64(300))]), (1, p64(3))]

    # [9] Address -> qword-and-unit map (ring wrapped OR tree).
    wa0, wa1, wv0, wv1 = b"\x91" * 20, b"\x92" * 20, 1111, 2222
    if not tree_maps:
        wei_va = H + 0x1C000
        wb = bytearray(4 * 0x20)
        wb[3 * 0x20:3 * 0x20 + 20] = wa0
        struct.pack_into("<Q", wb, 3 * 0x20 + 0x18, wv0)
        wb[0:20] = wa1
        struct.pack_into("<Q", wb, 0x18, wv1)
        heap[wei_va] = bytes(wb)
        struct.pack_into("<QQQQ", buf, 0x2678, 4, wei_va, 3, 2)
    else:
        wei_node_va = H + 0x1C000
        wn = bytearray(0x140)
        wn[0x60:0x60 + 20], wn[0x60 + 20:0x60 + 40] = wa0, wa1
        struct.pack_into("<QQ", wn, 0x8, wv0, wv1)
        struct.pack_into("<H", wn, 0x13E, 2)
        heap[wei_node_va] = bytes(wn)
        struct.pack_into("<QQQQ", buf, 0x2678, 1 << 63, wei_node_va, 0, 2)
    wei_spec = [(0, wa0 + wa1), (1, [(0, p64(wv0) + p64(wv1)), (1, b"")]), (2, p64(2))]

    # [11] Raw 32B leaf.
    hash32 = b"\xb5" * 32
    buf[0x26B0:0x26D0] = hash32

    # [12] Wrapped VecDeque<0xc0B> (cap=4, head=3, len=2: slot 3 then slot 0).
    dq_va, dq_bin_va = H + 0x1E000, H + 0x1E800
    dq_bin = b"\x01\x02\x03"
    heap[dq_bin_va] = dq_bin
    d0 = make_event_row(50, b"\xc1" * 20, b"\xc2" * 20, b"\xc3" * 32, b"\xc4" * 20, (b"\xc5" * 32, 1, 51, 52, 0, 0))
    d1 = make_event_row(60, b"\xd1" * 20, b"\xd2" * 20, b"\xd3" * 32, b"\xd4" * 20, (b"\xd5" * 32, 2, 61, 62, dq_bin_va, 3))
    dq = bytearray(4 * 0xC0)
    dq[3 * 0xC0:4 * 0xC0] = d0
    dq[0:0xC0] = d1
    heap[dq_va] = bytes(dq)
    struct.pack_into("<QQQQ", buf, 0x2658, 4, dq_va, 3, 2)
    dq_spec = [
        (0, [
            (0, p64(50) + p64(60)),
            (1, b"\xc1" * 20 + b"\xd1" * 20),
            (2, b"\xc2" * 20 + b"\xd2" * 20),
            (3, b"\xc3" * 32 + b"\xd3" * 32),
            (4, b"\xc4" * 20 + b"\xd4" * 20),
            (5, [
                (0, [
                    (0, b"\xc5" * 32 + b"\xd5" * 32),
                    (1, p32(1) + p32(2)),
                    (2, p64(51) + p64(61)),
                    (3, p64(52) + p64(62)),
                    (4, p64(0) + p64(3) + dq_bin),
                ]),
                (1, p64(1) + p64(1)),
            ]),
        ]),
        (1, p64(2)),
    ]

    # [13] Option<u64> = Some.
    struct.pack_into("<I4xQ", buf, 0x1EB8, 1, 0xDEADBEEFCAFEBABE)
    opt_spec = [(0, p64(0xDEADBEEFCAFEBABE)), (1, p64(1))]

    spec = [
        (0, state_spec),
        (1, latest_hash),
        (2, q0_spec),
        (3, q1_spec),
        (4, b"\x01"),
        (5, pv_spec),
        (6, ev_spec),
        (7, b"\x00"),
        (8, set_spec),
        (9, wei_spec),
        (10, b"\x01"),
        (11, hash32),
        (12, dq_spec),
        (13, opt_spec),
        (14, b"\x00"),
    ]
    return bytes(buf), heap, spec


def verify_executed(xi):
    """Execute #115 0x566fe80 + 0x566ff20 on empty, ring, tree, invariance, and 7 slow-path controls."""
    empty_buf = make_sealed_empty()
    ret_e, tree_e, steps_e, slow_e = execute_hyper_evm(xi, empty_buf)
    assert ret_e == 4 and slow_e == [] and tree_e == spec_empty_tree(), "sealed empty mismatch"

    pop_buf, pop_heap, pop_spec = make_populated_fixture(tree_maps=False)
    ret_r, tree_r, steps_r, slow_r = execute_hyper_evm(xi, pop_buf, pop_heap)
    assert ret_r == 4 and slow_r == [] and tree_r == pop_spec, "populated ring mismatch"

    tree_buf, tree_heap, tree_spec = make_populated_fixture(tree_maps=True)
    ret_t, tree_t, steps_t, slow_t = execute_hyper_evm(xi, tree_buf, tree_heap)
    assert ret_t == 4 and slow_t == [] and tree_t == tree_spec == pop_spec, "populated tree mismatch"

    # Unread gaps in [0] state & [1] header prefix must not change #115 output.
    mut = bytearray(pop_buf)
    for off in (0x40, 0x950, 0x1250, 0x1B1A, 0x1B40 + 0x10):
        mut[off] ^= 0xFF
    ret_u, tree_u, _, _ = execute_hyper_evm(xi, bytes(mut), pop_heap)
    assert ret_u == 4 and tree_u == pop_spec, "unread gap invariance failed"

    # Negative controls: uninitialized OnceLock triggers exact native lazy initializers.
    # (1) [1] SealedHeader +0x300 = 0 -> calls 0x43ccd70.
    bad_hdr = bytearray(empty_buf)
    struct.pack_into("<Q", bad_hdr, 0x1B40 + 0x300, 0)
    ret_b1, _, _, slow_b1 = execute_hyper_evm(xi, bytes(bad_hdr))
    assert ret_b1 is None and slow_b1 == [0x43CCD70], f"[1] slow control: {slow_b1}"

    # (2) [2.2] Option<SealedHeader> tag=0 (Some) with +0x300 = 0 -> calls 0x43ccd70.
    bad_qhdr = bytearray(empty_buf)
    struct.pack_into("<I", bad_qhdr, 0x1EC8, 0)
    ret_b2, _, _, slow_b2 = execute_hyper_evm(xi, bytes(bad_qhdr))
    assert ret_b2 is None and slow_b2 == [0x43CCD70], f"[2.2] slow control: {slow_b2}"

    # (3..7) Each of the 5 Tx arms 0..=4 with nonzero state calls its exact lazy initializer.
    tx_vec_va = H + 0x12000
    for tag, (_, coff, slow_va) in TX_ARMS.items():
        mut_heap = dict(pop_heap)
        rows = bytearray(mut_heap[tx_vec_va])
        struct.pack_into("<I", rows, tag * 0x160 + 0x10 + coff + 0x20, 1)
        mut_heap[tx_vec_va] = bytes(rows)
        ret_tx, _, _, slow_tx = execute_hyper_evm(xi, pop_buf, mut_heap)
        assert ret_tx is None and slow_tx == [slow_va], f"tx tag {tag} slow control: {slow_tx}"

    return steps_e, steps_r, steps_t


def check_rust_implementation(src, root_src):
    """Bind hyper_evm.rs constants and checkpoint_root.rs slot-31 wiring."""
    fails = []

    def expect(cond, msg):
        if not cond:
            fails.append(msg)

    def const_int(name):
        m = re.search(rf"const {name}: (?:usize|u64|u32) = (0x[0-9a-fA-F]+|\d+);", src)
        return int(m.group(1), 0) if m else None

    want_ints = {
        "SLOT": 31, "HYPER_EVM": 0x1108, "HYPER_EVM_LEN": 0x26D8,
        "STATE": 0x0, "STATE_LEN": 0x1B40, "LATEST_BLOCK": 0x1B40,
        "PAIR_VEC": 0x2628, "EVENT_VEC": 0x2640, "PAIR_SET": 0x2698,
        "WEI_MAP_OFF": 0x2678, "HASH32": 0x26B0, "EVENT_DEQUE": 0x2658,
        "OPT_WORD": 0x1EB8, "LTHASH_LEN": 0x810, "LTHASH_ARRAY_LEN": 0x800,
        "STATE_MAP_OFF": 0x1B20, "SEALED_HEADER_LEN": 0x378,
        "SEALED_STATE_OFF": 0x300, "SEALED_STATE_READY": 2,
        "SEALED_HASH_OFF": 0x309, "SEALED_OPT_NONE_TAG": 2,
        "QUEUE_LEN": 0x3B0, "QUEUE_TX_GROUP": 0x378, "QUEUE_PAIR": 0x3A0,
        "TX_ROW_STRIDE": 0x160, "TX_ENUM_OFF": 0x10, "TX_ENUM_LEN": 0x150,
        "PAIR_VEC_STRIDE": 0x38, "EVENT_STRIDE": 0xC0,
        "EVENT_OPT_OFF": 0x28, "EVENT_OPT_LEN": 0x58,
        "PAIR_SET_KEY_STRIDE": 0x10, "PAIR_SET_PARENT": 0xB0,
        "PAIR_SET_PARENT_IDX": 0xB8, "PAIR_SET_LEN": 0xBA, "PAIR_SET_EDGES": 0xC0,
    }
    for name, want in want_ints.items():
        got = const_int(name)
        expect(got == want, f"{name}: {got} != {want:#x}")

    expect("const QUEUES: [(u64, usize); 2] = [(2, 0x1ec8), (3, 0x2278)];" in src, "QUEUES")
    expect("const BOOLS: [(u64, usize); 4] = [(4, 0x26d0), (7, 0x26d1), (10, 0x26d2), (14, 0x26d3)];" in src, "BOOLS")
    expect("const LTHASH_OFFSETS: [usize; 3] = [0xf8, 0xa00, 0x1308];" in src, "LTHASH_OFFSETS")
    expect("const TX_CACHE_OFFSETS: [usize; 5] = [0xe8, 0xf8, 0x108, 0x128, 0x118];" in src, "TX_CACHE_OFFSETS")

    for name, want in (
        ("STATE_HASH_MAP", (0x40, 32, 0x20, 0x2C0, 0x0, 0x160, 0x20, 0x2CA, 0x2D0)),
        ("TX_MAP", (0x30, 20, 0x18, 0x0, 0x110, 0x8, 0x18, 0x1EE, 0x1F0)),
        ("WEI_MAP", (0x20, 20, 0x18, 0x0, 0x60, 0x8, 0x8, 0x13E, 0x140)),
    ):
        m = re.search(
            rf"const {name}: Map = Map \{{\s*stride: (\w+),\s*key: (\w+),\s*offset: (\w+),\s*"
            rf"slots: \((\w+), (\w+), (\w+), (\w+), (\w+), (\w+)\),?\s*\}};",
            src,
        )
        got = tuple(int(x, 0) for x in m.groups()) if m else None
        expect(got == want, f"{name}: {got} != {want}")

    expect("mod hyper_evm;" in root_src and ".chain(hyper_evm::rows(image, allocations))" in root_src, "checkpoint_root.rs wiring")
    return fails


def run_mutation_controls(xi, rel, rust_src, root_src):
    """Apply 34 non-vacuous mutation controls (10 relocation, 12 executed ELF, 12 Rust)."""
    # 1) 10 relocation rebinding controls.
    rel_targets = [
        ("slot 31 hyper_evm visit", 0x64A8520 + 24),
        ("[0] state visit", 0x64AB728 + 24),
        ("[1] SealedHeader visit", 0x64AB750 + 24),
        ("[2,3] block queue visit", 0x64AB778 + 24),
        ("[5] pair vec visit", 0x64AB7A0 + 24),
        ("[6] event vec visit", 0x64AB7C8 + 24),
        ("[8] pair set visit", 0x64AB7F0 + 24),
        ("[9] wei map visit", 0x64A8728 + 24),
        ("[12] event deque visit", 0x64AB840 + 24),
        ("[13] Option<u64> visit", 0x64A8340 + 24),
    ]
    for label, slot in rel_targets:
        mut_rel = dict(rel)
        mut_rel[slot] = rel[slot] + 0x10
        assert check_binary_static(xi, mut_rel), f"relocation control missed: {label}"

    # 2) 12 executed #115 ELF byte-mutation controls (exact expected failure mode).
    pop_buf, pop_heap, pop_spec = make_populated_fixture(tree_maps=False)
    tree_buf, tree_heap, tree_spec = make_populated_fixture(tree_maps=True)

    # Verify exact instruction bytes before patching.
    elf_mutations = [
        # (label, va, old_b, new_b, use_tree, want_ret)
        ("hyper_evm create len 15->14", 0x566FF03, 0x0F, 0x0E, False, 3),
        ("hyper_evm arity check 15->14", 0x56700BF, 0x0F, 0x0E, False, 3),
        ("[0] LtHash[0] offset 0xf8->0xf0", 0x520914D, 0xF8, 0xF0, False, 4),
        ("[0.1] ring value offset 0x20->0x18", 0x4DA0B05, 0x20, 0x18, False, 4),
        ("[0.1] tree value offset 0x160->0x150", 0x513F05F, 0x60, 0x50, True, 4),
        ("[1] SealedHeader hash offset 0x309->0x308", 0x430589A, 0x09, 0x08, False, 4),
        ("[2.1] pair qword offset 0x8->0x0", 0x46F4593, 0x08, 0x00, False, 4),
        ("[2.2] Option<SealedHeader> None tag 2->3", 0x45141F9, 0x02, 0x03, False, None),
        ("[5] pair vec Address offset 0x20->0x18", 0x37C2A3B, 0x20, 0x18, False, 4),
        ("[6] event qword offset 0x20->0x28", 0x37BED4D, 0x20, 0x28, False, 4),
        ("[8] BTreeSet elem qword offset 8->0", 0x586A116, 0x08, 0x00, False, 4),
        ("[13] Option<u64> payload offset 8->0", 0x4D3EC1B, 0x08, 0x00, False, 4),
    ]
    for label, va, old_b, new_b, use_tree, want_ret in elf_mutations:
        actual = xi.blob[xi.offset(va)]
        assert actual == old_b, f"{label}: byte at {va:#x} is {actual:#x}, expected {old_b:#x}"
        buf = tree_buf if use_tree else pop_buf
        hp = tree_heap if use_tree else pop_heap
        spec = tree_spec if use_tree else pop_spec
        ret, tree, _, slow = execute_hyper_evm(xi, buf, hp, patches={va: new_b})
        if want_ret == 4:
            assert ret == 4 and tree != spec, f"ELF control missed: {label}"
        elif want_ret is None:
            assert ret is None and slow == [0x43CCD70], f"ELF slow control missed: {label} ({ret}, {slow})"
        else:
            assert ret == want_ret and tree is None, f"ELF arity control missed: {label}"

    # 3) 12 Rust source mutation controls.
    rust_mutations = [
        ("SLOT 31->30", "const SLOT: u64 = 31;", "const SLOT: u64 = 30;", False),
        ("HYPER_EVM offset", "const HYPER_EVM: usize = 0x1108;", "const HYPER_EVM: usize = 0x1110;", False),
        ("HYPER_EVM_LEN", "const HYPER_EVM_LEN: usize = 0x26d8;", "const HYPER_EVM_LEN: usize = 0x26d0;", False),
        ("LTHASH_OFFSETS", "[0xf8, 0xa00, 0x1308]", "[0xf0, 0xa00, 0x1308]", False),
        ("STATE_HASH_MAP slots", "(0x2c0, 0x0, 0x160, 0x20, 0x2ca, 0x2d0)", "(0x2c0, 0x0, 0x150, 0x20, 0x2ca, 0x2d0)", False),
        ("SEALED_HASH_OFF", "const SEALED_HASH_OFF: usize = 0x309;", "const SEALED_HASH_OFF: usize = 0x308;", False),
        ("TX_MAP slots", "(0x0, 0x110, 0x8, 0x18, 0x1ee, 0x1f0)", "(0x0, 0x100, 0x8, 0x18, 0x1ee, 0x1f0)", False),
        ("TX_CACHE_OFFSETS", "[0xe8, 0xf8, 0x108, 0x128, 0x118]", "[0xe8, 0xf8, 0x108, 0x118, 0x128]", False),
        ("PAIR_VEC_STRIDE", "const PAIR_VEC_STRIDE: usize = 0x38;", "const PAIR_VEC_STRIDE: usize = 0x30;", False),
        ("EVENT_STRIDE", "const EVENT_STRIDE: usize = 0xc0;", "const EVENT_STRIDE: usize = 0xb8;", False),
        ("PAIR_SET_LEN", "const PAIR_SET_LEN: usize = 0xba;", "const PAIR_SET_LEN: usize = 0xb8;", False),
        ("checkpoint_root wiring", ".chain(hyper_evm::rows(image, allocations))", "", True),
    ]
    for label, old, new, on_root in rust_mutations:
        target = root_src if on_root else rust_src
        assert old in target, f"Rust control needle missing: {label}"
        mutated = target.replace(old, new, 1)
        fails = check_rust_implementation(
            rust_src if on_root else mutated,
            mutated if on_root else root_src,
        )
        assert fails, f"Rust control missed: {label}"

    return len(rel_targets), len(elf_mutations), len(rust_mutations)


def main():
    parser = argparse.ArgumentParser(description="Verify compact Exchange root slot 31 (hyper_evm) against node #115.")
    parser.add_argument("--check", action="store_true", help="Run all static, executed, and mutation checks (default).")
    parser.add_argument("--cargo", action="store_true", help="Also run cargo +1.95.0 hl-node checkpoint tests.")
    args = parser.parse_args()

    blob = X.BINARY.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    assert len(blob) == TARGET_SIZE and digest == TARGET_SHA, f"target mismatch: {len(blob)} {digest}"
    print(f"PASS: authenticated node #115 ({len(blob)} bytes, SHA-256 {digest})")

    xi = X.Image(blob)
    rel = xi.relative()
    static_fails = check_binary_static(xi, rel)
    assert not static_fails, f"static binary check failed: {static_fails}"
    print(
        f"PASS: static #115 checks (slot 31 +0x1108/0x26d8, {len(FDE_RANGES)} exact FDEs, "
        f"{len(DESCRIPTORS)} descriptors, 2 option tag tuples, 5-arm Tx jump table 0x7bec2c, 0x3716040 sites)"
    )

    steps_e, steps_r, steps_t = verify_executed(xi)
    print(
        f"PASS: executed full #115 hyper_evm graph end-to-end (0x566fe80 + 0x566ff20, all 15 children): "
        f"sealed empty ({steps_e} steps), populated rings ({steps_r} steps), populated trees ({steps_t} steps), "
        f"unread-gap invariance, and 7/7 uninitialized OnceLock slow-path controls"
    )

    rust_src = RUST_HYPER_EVM.read_text()
    root_src = RUST_ROOT.read_text()
    rust_fails = check_rust_implementation(rust_src, root_src)
    assert not rust_fails, f"Rust binding check failed: {rust_fails}"
    print("PASS: Rust implementation constants, map layouts, and checkpoint_root.rs slot-31 wiring match #115")

    n_rel, n_elf, n_rust = run_mutation_controls(xi, rel, rust_src, root_src)
    total = n_rel + n_elf + n_rust
    print(f"PASS: mutation controls rejected {total}/{total} ({n_rel} relocation, {n_elf} executed ELF, {n_rust} Rust source)")

    if args.cargo:
        subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "--locked",
             "--manifest-path", "src/hl-node/Cargo.toml", "--lib", "checkpoint_root::hyper_evm"],
            cwd=ROOT, check=True,
        )
        subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "--locked",
             "--manifest-path", "src/hl-node/Cargo.toml",
             "--test", "checkpoint_hyper_evm", "--test", "checkpoint_root", "--test", "checkpoint_locus"],
            cwd=ROOT, check=True,
        )
        print("PASS: cargo +1.95.0 offline-locked hyper_evm unit and integration tests")


if __name__ == "__main__":
    main()
