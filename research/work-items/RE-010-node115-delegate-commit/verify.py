#!/usr/bin/env python3
"""RE-010 #3919: node #115 0x4221f40 commits every delegation that passes its 0x10b test; no refusal follows.

Static checks:
* exact FDE extents of the owner 0x3c34fd0, the functions run as real code and the three stubbed callees;
* the slots, the two reporter Locations, instruction witnesses and the call sites named in the README;
* reachability inside 0x4221f40 from 0x4221f9a, every call assumed to return (a superset of the real paths):
  one `ret` (0x42226e9), two 16-bit integer instructions, `mov $0x1a2,%ax` (0x42226ce) and the tag store
  `mov %ax,(%rdi)` (0x42226d2), and no jump into 0x42226cf..0x42226e9;
* the caller 0x3c34fd0 after a 0x1a2 tag (0x3c35961..0x3c359a6) calls 0x4225a30 and stores 0x1a2 without a branch.

Dynamic table (commit.tsv): 0x3c34fd0 in mode 2 interpreted from its entry to its return, with 0x4221f40, the map
entries and inserts, the ring growth 0x4560110/0x4560300 -> 0x43bc3d0 -> 0x43bd550, 0x4225a30, the error drop
0x42320d0 and the chrono helpers as real code; the history lookup, memcmp/memmove/memcpy, the allocator (slot
0x64df480), the overflow reporter (slot 0x64e4ea8) and the panic (slot 0x64df770) are stubs. Rows cover absent
+0xf0/+0x110 outer rows (or_default, first inner insert grows to 4), the active-stake overflow (0x4225b6c builds 0xc3
and drops it), and the date maximum 0x4679d0 taken when the lockup addition fails (new row 0x4222228, existing
row 0x4222453). Existing rows whose lock runs past `now` (now + 43200 s, now + 604800 s) show that the existing-row
lockup starts from `now` (block+0x58, 0x4222349/0x4222352), not from the row's time. Every changed heap byte is
listed; a whole-heap comparison fails the run if any byte outside the listed regions and the output record changes.
Corruption controls: each patched byte (or byte run) must change the table.

The captured binary is not executed.
"""
import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R15, RAX, RDI, RDX, RSI, SHA256, Halt, Machine, decode_range, load_image,
)

TABLE = HERE / "commit.tsv"

OWNER, CORE = 0x3C34FD0, 0x4221F40
ACTIVE_ADD, DROP, DATE_MAX = 0x4225A30, 0x42320D0, 0x4679D0
GROWS = {0x64EABD0: 0x4560110, 0x64EAC28: 0x4560300, 0x64E68E0: 0x43BC3D0, 0x64E6520: 0x43BC3D0}
ALLOC_SLOT, ALLOC_FN, GROW_ERROR_SLOT = 0x64DF480, 0x6355830, 0x64DF498
MEMCPY_SLOT, MEMCPY_STUB = 0x64DF508, 0x7700000300               # GLOB_DAT import, synthetic address
BEFORE_TEST, TEST_PASSED, DEBIT_STORE = 0x4221F88, 0x4221F9A, 0x4222002
SUCCESS_TAG, TAG_STORE, CORE_RET = 0x42226CE, 0x42226D2, 0x42226E9
HISTORY, REPORTER, PANIC = 0x3BE6F50, 0x4524E40, 0x1680BD0
REAL = frozenset({
    CORE, 0x3CD7640, 0x4556850, 0x3900830, 0x4557AD0, 0x4554CB0, 0x4555050,      # front searches, +0x228 entry
    0x3F166D0, 0x3CD4220, 0x3F15960, 0x3CC7C40, 0x3CCE6E0, 0x3F14A50, 0x3CCD210,  # entries and or_default
    0x45466B0, 0x4547890, 0x4545D00, 0x4546B50, 0x4549130,                        # ring inserts
    0x4551930, 0x45523A0, 0x4554E80, 0x45535A0, 0x45776E0, 0x457BB90, 0x4570D70, 0x4570B30, 0x457A890,
    0x4225A30, 0x15ED960, 0x162A9A0, 0x16290D0,                                   # active add, chrono helpers
    DROP, 0x4560110, 0x4560300, 0x43BC3D0, 0x43BD550,                            # error drop, ring growth
})
EXTENTS = {
    OWNER: 0x3C35A0E, CORE: 0x4222753, 0x3CD7640: 0x3CD7A9F, 0x4556850: 0x4556A4D, 0x3900830: 0x390090A,
    0x4557AD0: 0x4557CBC, 0x4554CB0: 0x4554E77, 0x4555050: 0x455524D, 0x3F166D0: 0x3F1681C, 0x3CD4220: 0x3CD45F8,
    0x3F15960: 0x3F15AAC, 0x3CC7C40: 0x3CC809F, 0x3CCE6E0: 0x3CCEAB8, 0x3F14A50: 0x3F14BBE, 0x3CCD210: 0x3CCD66F,
    0x45466B0: 0x45467B5, 0x4547890: 0x4547995, 0x4545D00: 0x4545E05, 0x4546B50: 0x4546C78, 0x4549130: 0x454925F,
    0x4551930: 0x4551AF7, 0x45523A0: 0x455259D, 0x4554E80: 0x455504B, 0x45535A0: 0x455379D, 0x45776E0: 0x45779D6,
    0x457BB90: 0x457BE86, 0x4570D70: 0x4571066, 0x4570B30: 0x4570D66, 0x457A890: 0x457AB03, 0x4225A30: 0x4225B7F,
    0x15ED960: 0x15EDB81, 0x162A9A0: 0x162AB02, 0x16290D0: 0x16292FC,
    HISTORY: 0x3BE71FC, REPORTER: 0x4524FB1, PANIC: 0x1680C04,
    DROP: 0x423241A, 0x4560110: 0x45601B4, 0x4560300: 0x45603A4, 0x43BC3D0: 0x43BC434, 0x43BD550: 0x43BD639,
    ALLOC_FN: 0x63558F2,
}
REPORT_SLOT, PANIC_SLOT = 0x64E4EA8, 0x64DF770
TIME_SLOTS = {0x64E0F70: 0x15ED960, 0x64E0F78: 0x162A9A0, 0x64E0AA0: 0x16290D0}
MEMCMP_SLOT, MEMMOVE_SLOT = 0x64DFB50, 0x64DF568                 # GLOB_DAT imports
MEMCMP_STUB, MEMMOVE_STUB = 0x7700000100, 0x7700000200           # synthetic import addresses
LOCATIONS = {0x6487460: ("l1/src/qtys/mod.rs", 835, 1), 0x6487478: ("l1/src/qtys/impl_wei.rs", 6, 1),
             0x647DC88: ("base/src/l1_map/entry.rs", 64, 17)}
PANIC_SITE, PANIC_TEXT = 0x4222712, (0x7C624D, b"Out of bounds access")  # rdi, esi 0x14, rdx 0x647dc88
PANIC_BRANCHES = [0x42222D5, 0x42224D5, 0x4222626, 0x42226C4]
CALLS = {0x4221FD2: 0x3F166D0, 0x4222045: 0x3CD4220, 0x422204D: 0x3F15960, 0x4222074: 0x3CC7C40,
         0x42224CB: 0x45466B0, 0x42224F5: 0x3CCE6E0, 0x42224FD: 0x3F14A50, 0x4222529: 0x3CCD210,
         0x42222AA: 0x3708BB0, 0x42225F3: 0x370A030, 0x42226BB: 0x4547890, 0x3C35950: CORE, 0x3C35988: 0x4225A30,
         0x4225B78: DROP, 0x43BC405: 0x43BD550}
WITNESS = {
    0x4221F88: "488b6a40",            # mov 0x40(%rdx),%rbp          amount
    0x4221F8C: "66b80b01",            # mov $0x10b,%ax
    0x4221F90: "48396a50",            # cmp %rbp,0x50(%rdx)          available
    0x4221F94: "0f8238070000",        # jb 0x42226d2
    0x4221F9A: "4989d4",              # mov %rdx,%r12                argument block
    0x4221FA5: "4889bc2488000000",    # mov %rdi,0x88(%rsp)          output record
    0x4221FC1: "0fb6828c000000",      # movzbl 0x8c(%rdx),%eax       no-lockup bit
    0x4221FDD: "498b2f",              # mov (%r15),%rbp              balance word
    0x4221FE8: "4829c5",              # sub %rax,%rbp
    0x4221FEB: "7311",                # jae 0x4221ffe
    0x4221FED: "488d3584542602",      # lea 0x6487478,%rsi           impl_wei.rs:6:1
    0x4221FF4: "31ed",                # xor %ebp,%ebp
    0x4221FF8: "ff15aa2e2c02",        # call *0x64e4ea8
    0x4221FFE: "4983c458",            # add $0x58,%r12               now
    0x4222002: "49892f",              # mov %rbp,(%r15)              the debit
    0x4222005: "488d05945823fc",      # lea 0x4578a0,%rax            lockup seconds by chain
    0x422200C: "f2420f1004f0",        # movsd (%rax,%r14,8),%xmm0
    0x4222079: "83bc24d000000001",    # cmpl $0x1,0xd0(%rsp)         delegation row exists
    0x4222093: "4885c9",              # test %rcx,%rcx               tree node or ring
    0x422209E: "0f8425020000",        # je 0x42222c9                 ring row
    0x42220B0: "498b5d00",            # mov 0x0(%r13),%rbx           tree row: delegated amount
    0x42220B7: "4801e8",              # add %rbp,%rax                tree row
    0x42220BA: "0f8252020000",        # jb 0x4222312
    0x42220C0: "49894500",            # mov %rax,0x0(%r13)           shared store of the sum
    0x42220C4: "80bc24a000000000",    # cmpb $0x0,0xa0(%rsp)         no-lockup, existing row
    0x42220D4: "0f846f020000",        # je 0x4222349                 lockup: compute a new locked-until
    0x42220DA: "418b4510",            # mov 0x10(%r13),%eax          no-lockup: the row's own time (nanos)
    0x42220E2: "498b4508",            # mov 0x8(%r13),%rax           no-lockup: the row's own date and secs
    0x4222349: "418b442408",          # mov 0x8(%r12),%eax           lockup, existing row: base now (nanos)
    0x4222352: "498b0424",            # mov (%r12),%rax              lockup, existing row: base now (date, secs)
    0x42222FA: "4c8d2c01",            # lea (%rcx,%rax,1),%r13       ring row
    0x42222FE: "4983c518",            # add $0x18,%r13               value at row + 0x18
    0x4222302: "498b5d00",            # mov 0x0(%r13),%rbx           ring row: delegated amount
    0x4222309: "4801e8",              # add %rbp,%rax
    0x422230C: "0f83aefdffff",        # jae 0x42220c0
    0x4222321: "4801eb",              # add %rbp,%rbx                after the report
    0x4222324: "48c7c0ffffffff",      # mov $-1,%rax
    0x422232B: "480f43c3",            # cmovae %rbx,%rax
    0x422232F: "49894500",            # mov %rax,0x0(%r13)           saturated sum
    0x4222333: "80bc24a000000000",    # cmpb $0x0,0xa0(%rsp)
    0x4222343: "0f8591fdffff",        # jne 0x42220da                no-lockup keeps the old time
    0x42220EF: "80bc24a000000000",    # cmpb $0x0,0xa0(%rsp)         no-lockup, new row
    0x4222101: "418b442408",          # mov 0x8(%r12),%eax           new row keeps now
    0x4222312: "488d3547512602",      # lea 0x6487460,%rsi           mod.rs:835:1
    0x4222453: "4c8d25765524fc",      # lea 0x4679d0,%r12            date maximum on a failed add
    0x422246B: "8b442408",            # mov 0x8(%rsp),%eax
    0x422246F: "41894510",            # mov %eax,0x10(%r13)          locked-until, low word
    0x4222477: "49894508",            # mov %rax,0x8(%r13)           locked-until
    0x4222502: "488b5820",            # mov 0x20(%rax),%rbx          validator total
    0x4222509: "4801e9",              # add %rbp,%rcx
    0x422250C: "0f82d8010000",        # jb 0x42226ea
    0x4222512: "48894820",            # mov %rcx,0x20(%rax)
    0x4222548: "4885c9",              # test %rcx,%rcx               tree node or ring
    0x422254B: "0f84c1000000",        # je 0x4222612                 ring record
    0x4222565: "4c8b33",              # mov (%rbx),%r14              tree record: current
    0x4222568: "488b8424b8000000",    # mov 0xb8(%rsp),%rax          epoch
    0x4222570: "483b4310",            # cmp 0x10(%rbx),%rax
    0x422264B: "488d1c01",            # lea (%rcx,%rax,1),%rbx       ring record
    0x422264F: "4883c318",            # add $0x18,%rbx
    0x4222653: "4c8b33",              # mov (%rbx),%r14              ring record: current
    0x4222656: "488b8424b8000000",    # mov 0xb8(%rsp),%rax          epoch
    0x422265E: "483b4310",            # cmp 0x10(%rbx),%rax          last epoch
    0x4222662: "0f850effffff",        # jne 0x4222576                roll the minimum
    0x4222668: "e911ffffff",          # jmp 0x422257e
    0x4222576: "48894310",            # mov %rax,0x10(%rbx)          last epoch
    0x422257A: "4c897308",            # mov %r14,0x8(%rbx)           epoch minimum
    0x4222581: "4801e8",              # add %rbp,%rax
    0x4222584: "0f82a1010000",        # jb 0x422272b
    0x422258A: "488903",              # mov %rax,(%rbx)
    0x4222592: "48896c2438",          # mov %rbp,0x38(%rsp)          new record: current
    0x4222597: "48c744244000000000",  # movq $0x0,0x40(%rsp)         new record: minimum
    0x42225A0: "488b8424b8000000",    # mov 0xb8(%rsp),%rax          new record: epoch
    0x42226C6: "488bbc2488000000",    # mov 0x88(%rsp),%rdi
    0x42226CE: "66b8a201",            # mov $0x1a2,%ax
    0x42226D2: "668907",              # mov %ax,(%rdi)
    0x42226E9: "c3",                  # ret
    0x42226EA: "488d356f4d2602",      # lea 0x6487460,%rsi
    0x42226F6: "ff15ac272c02",        # call *0x64e4ea8
    0x4222702: "48c7c1ffffffff",      # mov $-1,%rcx
    0x4222709: "480f43cb",            # cmovae %rbx,%rcx
    0x4222725: "ff1545d02b02",        # call *0x64df770
    0x422272B: "488d352e4d2602",      # lea 0x6487460,%rsi
    0x4222737: "ff156b272c02",        # call *0x64e4ea8
    0x4222743: "48c7c0ffffffff",      # mov $-1,%rax
    0x422274A: "490f43c6",            # cmovae %r14,%rax
    0x3C35955: "6681bc2450010000a201",  # cmpw $0x1a2,0x150(%rsp)
    0x3C3595F: "7546",                # jne 0x3c359a7
    0x3C35990: "66c703a201",          # movw $0x1a2,(%rbx)
    0x3C359A6: "c3",                  # ret
    0x3F16767: "488d0c5b",            # lea (%rbx,%rbx,2),%rcx       tree value: node + 24 * index + 8
    0x3F167E9: "4883c018",            # add $0x18,%rax               ring value: row + 0x18
    0x4222220: "c744245000000000",    # movl $0x0,0x50(%rsp)         new row: date addition failed
    0x4222228: "4c8d25a15724fc",      # lea 0x4679d0,%r12            new row: date maximum
    0x4222436: "7413",                # je 0x422244b                 date addition returned None
    0x422244B: "c744245000000000",    # movl $0x0,0x50(%rsp)
    0x422245A: "498b0424",            # mov (%r12),%rax              locked until from r12
    0x4225B54: "7216",                # jb 0x4225b6c                 active current + amount carries
    0x4225B56: "48894508",            # mov %rax,0x8(%rbp)           the only store of the sum
    0x4225B6C: "66c7442420c300",      # movw $0xc3,0x20(%rsp)        error value 0xc3, no store
    0x4225B78: "e853c50000",          # call 0x42320d0               drop it
    0x45466D9: "ff15f144fa01",        # call *0x64eabd0              delegation ring full: grow
    0x45478B9: "ff156933fa01",        # call *0x64eac28              record ring full: grow
    0x43BC3E5: "41be04000000",        # mov $0x4,%r14d               minimum capacity 4
    0x43BD601: "ff15791e1202",        # call *0x64df480              allocate
}
CONTROLS = (
    ("debit_borrow_taken", 0x4221FEB, 0x73, 0x72),
    ("debit_adds", 0x4221FE9, 0x29, 0x01),
    ("delegation_subtracts", 0x422230A, 0x01, 0x29),
    ("no_lockup_test_inverted", 0x42220D5, 0x84, 0x85),
    ("total_subtracts", 0x422250A, 0x01, 0x29),
    ("epoch_test_inverted", 0x4222663, 0x85, 0x84),
    ("new_record_minimum", 0x422259C, 0x00, 0x01),
    ("success_tag", 0x42226D0, 0xA2, 0x0B),
    ("active_overflow_stores", 0x4225B54, 0x72, 0x73),
    ("new_row_date_max_elsewhere", 0x422222B, 0xA1, 0xB1),
    ("existing_row_date_max_elsewhere", 0x4222456, 0x76, 0x86),
    ("grow_to_eight", 0x43BC3E7, 0x04, 0x08),
    # Review finding on 9ed837692f: `mov (%r12),%rax` -> `mov 0x8(%r13),%rax`, the existing-row lockup starts from
    # the row's own date and seconds instead of `now`.
    ("existing_row_base_is_row", 0x4222354, b"\x04\x24", b"\x45\x08"),
)
LOCKED_LATER = ("existing_lock_unexpired", "existing_lock_past_lockup")  # rows that control must change
# Review finding on 514d848c37: rows without lockup whose lock runs past `now` (to now + 43200 s and to now + 604800 s,
# beyond now + the lockup); the inverted no-lockup test 0x42220d5 must change both.
KEPT_LATER = ("existing_no_lockup_unexpired", "existing_no_lockup_past_lockup")
MUST_CHANGE = dict(existing_row_base_is_row=LOCKED_LATER, no_lockup_test_inverted=KEPT_LATER)


def run_of(value):
    """A control's byte (int) or byte run (bytes) as bytes."""
    return bytes([value]) if isinstance(value, int) else value


def shown(value):
    return "%#04x" % value if isinstance(value, int) else value.hex()

STATE = HEAP_BASE + 0x1000
BLOCK, OUT, HIST = HEAP_BASE + 0x4000, HEAP_BASE + 0x6000, HEAP_BASE + 0x7000
BUFFERS = dict(active=(0x10, 0x28), profile=(0xD0, 0x70), runtime=(0x288, 0x30), balance=(0x228, 0x30),
               pending=(0x268, 0x28), delegations=(0xF0, 0x38), validators=(0x110, 0x40))
INNER = dict(dlg=0x30, rec=0x30)
ADDRESS = {name: HEAP_BASE + 0x10000 + 0x1000 * i for i, name in enumerate(list(BUFFERS) + list(INNER))}
USER = bytes(range(0x31, 0x45))
VALIDATOR = bytes(range(0x61, 0x75))
OTHER = bytes([0x70]) + bytes(19)
CLOCK, EPOCH = 0x1234, 7
MAX = (1 << 64) - 1


def date(year, ordinal, flags):
    return (year << 13) | (ordinal << 4) | flags


def stamp(raw):
    """Chrono-packed (date, secs, nanos) as `days from CE:secs:nanos`, the model's JailingTime words."""
    packed, secs, nanos = struct.unpack("<iII", raw)
    year, ordinal = packed >> 13, packed >> 4 & 0x1FF
    y = year - 1
    return "%d:%d:%d" % (y * 365 + y // 4 - y // 100 + y // 400 + ordinal, secs, nanos)


NOW = struct.pack("<iII", date(2025, 166, 0o11), 3600, 0)  # chrono packed 2025-06-15 01:00:00 (flags 0o11, E)
OLD = struct.pack("<iII", date(2025, 100, 0o11), 5, 0)
LATE = struct.pack("<iII", date(262142, 365, 0o16), 82800, 0)  # 262142-12-31 23:00:00 (flags 0o16, G)
LEAP = struct.pack("<iII", date(2025, 166, 0o11), 86399, 1500000000)  # 2025-06-15 23:59:60.5
MAX_STAMP = struct.pack("<iII", date(262142, 365, 0o16), 86399, 999999999)
UNEXPIRED = struct.pack("<iII", date(2025, 166, 0o11), 46800, 0)  # now + 43200 s: a lock that has not expired
BEYOND = struct.pack("<iII", date(2025, 173, 0o11), 3600, 0)  # now + 604800 s: past now + the Mainnet lockup
BASE = dict(chain=3, no_lockup=0, now=NOW, balance=1000, pending=None, amount=500, delegation=None, locked=OLD,
            record=None, total=300, active=5000, shrink=None, user_row=True, validator_row=True)
SCENARIOS = (
    ("new_lockup", {}),
    ("new_no_lockup", dict(no_lockup=1)),
    ("existing_lockup", dict(delegation=200, record=(200, 50, EPOCH))),
    ("existing_no_lockup", dict(no_lockup=1, delegation=200, record=(200, 50, EPOCH))),
    ("existing_next_epoch", dict(delegation=200, record=(200, 50, EPOCH - 1))),
    ("existing_lock_unexpired", dict(delegation=200, locked=UNEXPIRED, record=(200, 50, EPOCH))),
    ("existing_lock_past_lockup", dict(delegation=200, locked=BEYOND, record=(200, 50, EPOCH))),
    ("existing_no_lockup_unexpired", dict(no_lockup=1, delegation=200, locked=UNEXPIRED, record=(200, 50, EPOCH))),
    ("existing_no_lockup_past_lockup", dict(no_lockup=1, delegation=200, locked=BEYOND, record=(200, 50, EPOCH))),
    ("lockup_local", dict(chain=0)),
    ("lockup_sandbox", dict(chain=1)),
    ("lockup_testnet", dict(chain=2)),
    ("pending_left", dict(pending=300, amount=700)),
    ("whole_balance", dict(amount=1000)),
    ("delegation_saturates", dict(delegation=MAX - 100, record=(200, 50, EPOCH))),
    ("total_saturates", dict(total=MAX - 100)),
    ("record_saturates", dict(delegation=200, record=(MAX - 100, 50, EPOCH))),
    ("contract_balance_below_amount", dict(shrink=200)),
    ("active_overflow", dict(active=MAX - 100)),
    ("lockup_date_max", dict(now=LATE)),
    ("existing_date_max", dict(now=LATE, delegation=200, record=(200, 50, EPOCH))),
    ("date_max_in_range", dict(chain=1, now=LATE)),
    ("lockup_leap_second", dict(now=LEAP)),
    ("no_user_row", dict(user_row=False)),
    ("no_validator_row", dict(validator_row=False)),
    ("no_outer_rows", dict(user_row=False, validator_row=False)),
    ("no_outer_rows_no_lockup", dict(user_row=False, validator_row=False, no_lockup=1)),
)
COLUMNS = ("scenario", "chain", "no_lockup", "now", "balance", "pending", "amount", "delegation", "record", "total",
           "active", "result", "reports", "calls", "debit_store", "balance_after", "delegation_after", "total_after",
           "record_after", "active_after", "changed")
INPUTS = COLUMNS.index("result")


class Failure(Exception):
    pass


class Tracing(Machine):
    """Shrinks the balance word before the 0x10b test (contract row only) and records the debit's pointer."""

    def step(self, row):
        if row.va == BEFORE_TEST and self.shrink is not None:
            self.memory.write(ADDRESS["balance"] + 0x18, 8, self.shrink)
        elif row.va == DEBIT_STORE:
            self.debits.append(self.regs[R15])
        elif row.va == DROP:
            self.events.append("drop:%#x" % self.memory.read(self.regs[RDI], 2))
        return super().step(row)


def u64s(*words):
    return b"".join(word.to_bytes(8, "little") for word in words)


def ring(mem, header, buffer, stride, rows, cap=4):
    mem.put_bytes(header, u64s(cap, buffer, 0, len(rows)))
    for index, (key, value) in enumerate(rows):
        mem.put_bytes(buffer + stride * index, key + bytes(4) + value)


def ring_find(mem, header, stride, key):
    """Address of the ring row whose key is `key`, or None."""
    cap, ptr, head, length = (mem.read(header + 8 * i, 8) for i in range(4))
    for i in range(length):
        at = ptr + ((head + i) % cap) * stride
        if mem.bytes_at(at, 20) == key:
            return at
    return None


def ring_rows(mem, header, stride):
    cap, ptr, head, length = (mem.read(header + 8 * i, 8) for i in range(4))
    return {bytes(row[:20]): row for row in
            (mem.bytes_at(ptr + ((head + i) % cap) * stride, stride) for i in range(length))}


def when(raw, now):
    if raw == now:
        return "now"
    if raw == OLD:
        return "old"
    if raw == MAX_STAMP:
        return "max"
    (d0, s0, n0), (d1, s1, n1) = struct.unpack("<iII", now), struct.unpack("<iII", raw)
    if d1 >> 13 == d0 >> 13 and d1 & 15 == d0 & 15 and n1 == n0:
        return "now+%ds" % (((d1 >> 4 & 0x1FF) - (d0 >> 4 & 0x1FF)) * 86400 + s1 - s0)
    return stamp(raw)


def build(mem, case):
    mem.put_bytes(STATE, bytes(0x320))
    mem.write(STATE + 0x80, 8, CLOCK)
    mem.write(HIST, 8, EPOCH)
    # An absent outer row leaves its inner buffer unwritten (poison); the allocator stub hands that buffer out.
    dlg = [] if case["delegation"] is None else [(VALIDATOR, u64s(case["delegation"]) + case["locked"] + bytes(4))]
    dlg = dlg + [(OTHER, u64s(77) + OLD + bytes(4))] if case["user_row"] else []
    rec = [] if case["record"] is None else [(USER, u64s(*case["record"]))]
    rec = rec + [(OTHER, u64s(9, 9, 9))] if case["validator_row"] else []
    rows = dict(active=[(VALIDATOR, u64s(0, case["active"]))], profile=[(VALIDATOR, bytes(0x58))],
                runtime=[(VALIDATOR, bytes(24))], balance=[(USER, u64s(case["balance"], 0, 0))],
                pending=[] if case["pending"] is None else [(USER, u64s(case["pending"], 0))],
                delegations=[(USER, u64s(4, ADDRESS["dlg"], 0, len(dlg)))] if case["user_row"] else [],
                validators=[(VALIDATOR, u64s(4, ADDRESS["rec"], 0, len(rec), case["total"]))]
                if case["validator_row"] else [])
    for name, (offset, stride) in BUFFERS.items():
        ring(mem, STATE + offset, ADDRESS[name], stride, rows[name])
    for index, (key, value) in enumerate(dlg):
        mem.put_bytes(ADDRESS["dlg"] + INNER["dlg"] * index, key + bytes(4) + value)
    for index, (key, value) in enumerate(rec):
        mem.put_bytes(ADDRESS["rec"] + INNER["rec"] * index, key + bytes(4) + value)
    block = u64s(2, case["no_lockup"], case["amount"]) + case["now"] + USER + VALIDATOR + bytes([case["chain"], 0, 0, 0])
    mem.put_bytes(BLOCK, block)
    mem.put_bytes(OUT, bytes(0x70))


def changed(before, after):
    parts = []
    for name in before:
        diff = [i for i, (a, b) in enumerate(zip(before[name], after[name])) if a != b]
        spans = []
        for i in diff:
            if spans and spans[-1][1] == i:
                spans[-1][1] = i + 1
            else:
                spans.append([i, i + 1])
        parts += ["%s+%#x..%#x" % (name, a, b) for a, b in spans]
    return ",".join(parts) or "-"


def stray_writes(before, after, covered):
    """Heap offsets whose byte changed outside every compared region (`covered`: half-open offset spans)."""
    stray = []
    for page in range(0, len(before), 0x1000):
        old, new = before[page:page + 0x1000], after[page:page + 0x1000]
        if old != new:
            stray += [page + i for i, (a, b) in enumerate(zip(old, new))
                      if a != b and not any(lo <= page + i < hi for lo, hi in covered)]
    return stray


def run(image, case, patches, uncovered=()):
    m = Tracing(image, patches)
    mem = m.memory
    mem.reset()
    relative = image.relative()
    for slot in (REPORT_SLOT, PANIC_SLOT, *TIME_SLOTS, *GROWS, ALLOC_SLOT, GROW_ERROR_SLOT):
        mem.statics[slot] = relative[slot]
    mem.statics[MEMCMP_SLOT], mem.statics[MEMMOVE_SLOT] = MEMCMP_STUB, MEMMOVE_STUB
    mem.statics[MEMCPY_SLOT] = MEMCPY_STUB
    m.real = REAL
    reports = []
    m.events = []
    # Buffers for the inner rings of absent outer rows, in the order the target inserts (delegation, then record).
    free = [ADDRESS[name] for name, row in (("dlg", "user_row"), ("rec", "validator_row")) if not case[row]]

    def alloc(mm):
        if not free or mm.regs[RDI] > 4 * INNER["dlg"]:
            raise Halt("unexpected allocation of %#x bytes" % mm.regs[RDI])
        m.events.append("alloc:%#x" % mm.regs[RDI])
        mm.regs[RAX] = free.pop(0)

    def memcmp(mm):
        count = mm.regs[RDX]
        a, b = mem.bytes_at(mm.regs[RDI], count), mem.bytes_at(mm.regs[RSI], count)
        mm.regs[RAX] = 0 if a == b else 1 if a > b else 0xFFFFFFFF

    def memmove(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def grow_error(mm):
        raise Halt("allocation failure handler")

    def report(mm):
        reports.append("%s:%d:%d/%d" % (*image.location(mm.regs[RSI], relative), mm.regs[RDI] & 0xFFFFFFFF))

    def panic(mm):
        raise Halt("panic %s:%d:%d" % image.location(mm.regs[RDX], relative))

    def history(mm):
        mm.regs[RAX] = HIST

    m.calls = {HISTORY: history}
    m.slots = {MEMCMP_STUB: memcmp, MEMMOVE_STUB: memmove, MEMCPY_STUB: memmove, REPORTER: report, PANIC: panic,
               ALLOC_FN: alloc, relative[GROW_ERROR_SLOT]: grow_error}
    build(mem, case)
    m.shrink, m.debits = case["shrink"], []
    regions = dict(state=(STATE, 0x320), block=(BLOCK, 0x50), hist=(HIST, 8))
    regions.update({name: (ADDRESS[name], 4 * stride) for name, (_, stride) in BUFFERS.items()})
    regions.update({name: (ADDRESS[name], 4 * stride) for name, stride in INNER.items()})
    before = {name: mem.bytes_at(addr, size) for name, (addr, size) in regions.items()}
    heap = bytes(mem.heap)
    m.run(OWNER, {RDI: OUT, RSI: STATE, RDX: BLOCK})
    after = {name: mem.bytes_at(addr, size) for name, (addr, size) in regions.items()}
    # `changed` must be complete: outside the compared regions only the output record may change.
    covered = [(addr - HEAP_BASE, addr - HEAP_BASE + size) for name, (addr, size) in regions.items()
               if name not in uncovered]
    stray = stray_writes(heap, bytes(mem.heap), covered + [(OUT - HEAP_BASE, OUT - HEAP_BASE + 0x70)])
    if stray:
        raise Halt("heap writes outside the compared regions at %s" % ", ".join(hex(HEAP_BASE + i) for i in stray[:8]))
    user = ring_find(mem, STATE + 0xF0, BUFFERS["delegations"][1], USER)
    validator = ring_find(mem, STATE + 0x110, BUFFERS["validators"][1], VALIDATOR)
    if user is None or validator is None:
        raise Halt("no +0xf0 user row or +0x110 validator row after the call")
    if (mem.read(user + 0x20, 8), mem.read(validator + 0x20, 8)) != (ADDRESS["dlg"], ADDRESS["rec"]) or free:
        raise Halt("inner rings are not the dlg/rec buffers")
    dlg = ring_rows(mem, user + 0x18, INNER["dlg"]).get(VALIDATOR)
    rec = ring_rows(mem, validator + 0x18, INNER["rec"]).get(USER)
    value = ADDRESS["balance"] + 0x18
    return dict(
        result="%#x" % mem.read(OUT, 2), reports=";".join(reports) or "-", calls=",".join(m.events) or "-",
        debit_store=",".join("balance_row+0x18" if at == value else "%#x" % at for at in m.debits) or "-",
        balance_after=str(mem.read(value, 8)),
        delegation_after="-" if dlg is None else "%d@%s" % (int.from_bytes(dlg[0x18:0x20], "little"),
                                                             when(dlg[0x20:0x2C], case["now"])),
        total_after=str(mem.read(validator + 0x38, 8)),
        record_after="-" if rec is None else "/".join(str(int.from_bytes(rec[i:i + 8], "little"))
                                                       for i in (0x18, 0x20, 0x28)),
        active_after="%d/%d" % (mem.read(ADDRESS["active"] + 0x18, 8), mem.read(ADDRESS["active"] + 0x20, 8)),
        changed=changed(before, after))


def show(case, column):
    value = case[column]
    if column == "now":
        return stamp(value)
    if column == "delegation" and not case["user_row"] or column in ("record", "total") and not case["validator_row"]:
        return "absent"
    if value is None:
        return "-"
    if column == "delegation":
        return "%d@%s" % (value, when(case["locked"], case["now"]))
    if column == "record":
        return "/".join(map(str, value))
    return str(value)


def derive(image, patches=None):
    lines, problems = ["\t".join(COLUMNS)], []
    for name, overrides in SCENARIOS:
        case = dict(BASE, **overrides)
        try:
            observed = run(image, case, patches or {})
        except Halt as error:
            observed = {column: "-" for column in COLUMNS[INPUTS:]}
            observed["result"] = "halt:" + str(error).replace("\t", " ")
        if observed["result"] != "0x1a2":
            problems.append("%s: result %s" % (name, observed["result"]))
        if observed.get("debit_store") != "balance_row+0x18":
            problems.append("%s: debit store %s" % (name, observed.get("debit_store")))
        values = [name] + [show(case, column) for column in COLUMNS[1:INPUTS]] + [observed[c] for c in COLUMNS[INPUTS:]]
        lines.append("\t".join(values))
    return "\n".join(lines) + "\n", problems


def reachable(rows, start):
    seen, work = set(), [start]
    while work:
        va = work.pop()
        if va in seen:
            continue
        if va not in rows:
            raise Failure("%#x is not an instruction boundary inside 0x4221f40" % va)
        seen.add(va)
        row = rows[va]
        after = va + len(row.data)
        if row.op == "ret":
            continue
        if row.op == "jmpi":
            raise Failure("indirect jump at %#x" % va)
        work += [row.target] if row.op == "jmp" else [row.target, after] if row.op == "jcc" else [after]
    return seen


def word_sized(data):
    """A 16-bit integer instruction: operand-size prefix, optional REX, then no 0x0f escape."""
    if data[0] != 0x66:
        return False
    at = 2 if 0x40 <= data[1] <= 0x4F else 1
    return data[at] != 0x0F


def check_static(image):
    for start, end in EXTENTS.items():
        if image.exact_fde(start) != (start, end):
            raise Failure("FDE %#x does not end at %#x" % (start, end))
    relative = image.relative()
    slots = {**TIME_SLOTS, REPORT_SLOT: REPORTER, PANIC_SLOT: PANIC}
    for slot, target in slots.items():
        if relative.get(slot) != target:
            raise Failure("slot %#x is not RELATIVE to %#x" % (slot, target))
    for location, expected in LOCATIONS.items():
        if image.location(location, relative) != expected:
            raise Failure("Location %#x is not %s" % (location, expected))
    core = {row.va: row for row in decode_range(image, CORE, EXTENTS[CORE])}
    owner = {row.va: row for row in decode_range(image, OWNER, EXTENTS[OWNER])}
    rows = {**owner, **core}
    for start in (0x3F166D0, ACTIVE_ADD, 0x45466B0, 0x4547890, 0x43BC3D0, 0x43BD550):
        rows.update({row.va: row for row in decode_range(image, start, EXTENTS[start])})
    for slot, target in {**GROWS, ALLOC_SLOT: ALLOC_FN}.items():
        if image.relative().get(slot) != target:
            raise Failure("slot %#x is not RELATIVE to %#x" % (slot, target))
    raw = bytes(image.blob[image.offset(DATE_MAX):image.offset(DATE_MAX) + 12])
    if raw != MAX_STAMP or stamp(raw) != "95745399:86399:999999999":
        raise Failure("0x4679d0 is not 262142-12-31 23:59:59.999999999")
    drop = {row.va: row for row in decode_range(image, DROP, EXTENTS[DROP])}
    table = 0x7C7828 + struct.unpack_from("<i", image.blob, image.offset(0x7C7828 + 4 * (0xC3 - 0x3D)))[0]
    if table != 0x423228A or [drop[va].op for va in (0x423228A, 0x423228B, 0x423228D, 0x423228F)] != [
            "pop", "pop", "pop", "ret"]:
        raise Failure("0x42320d0 does not return directly for tag 0xc3")
    for va, raw in WITNESS.items():
        if va not in rows or rows[va].data.hex() != raw:
            raise Failure("instruction bytes at %#x differ from %s" % (va, raw))
    for va, target in CALLS.items():
        if rows[va].op != "call" or rows[va].target != target:
            raise Failure("call site %#x does not reach %#x" % (va, target))
    for name, va, old, _ in CONTROLS:
        at = max(start for start in rows if start <= va)
        if bytes(rows[at].data[va - at:va - at + len(run_of(old))]) != run_of(old):
            raise Failure("control %s: bytes at %#x are not %s" % (name, va, shown(old)))
    after = reachable(core, TEST_PASSED)
    rets = sorted(va for va in after if core[va].op == "ret")
    words = sorted(va for va in after if word_sized(core[va].data))
    targets = {core[va].target for va in after if core[va].op in ("jmp", "jcc")}
    entering = sorted(t for t in targets if SUCCESS_TAG < t <= CORE_RET)
    direct = {va: core[va].target for va in after if core[va].op == "call"}
    indirect = {}
    for va in after:
        data = core[va].data
        if core[va].op == "calli":
            if data[:2].hex() != "ff15":
                raise Failure("indirect call at %#x is not through a RIP-relative slot" % va)
            indirect[va] = va + len(data) + struct.unpack_from("<i", data, 2)[0]
    if rets != [CORE_RET] or words != [SUCCESS_TAG, TAG_STORE] or entering:
        raise Failure("after 0x4221f9a: rets %s, 16-bit instructions %s, jumps into the tail %s"
                      % ([hex(v) for v in rets], [hex(v) for v in words], [hex(v) for v in entering]))
    text_at, text = PANIC_TEXT
    if bytes(image.blob[image.offset(text_at):image.offset(text_at) + len(text)]) != text:
        raise Failure("panic message at %#x is not %r" % PANIC_TEXT)
    panics = sorted(va for va in after if core[va].op == "jcc" and core[va].target == PANIC_SITE)
    if panics != PANIC_BRANCHES:
        raise Failure("branches to the panic: %s" % [hex(va) for va in panics])
    if min(after) != TEST_PASSED or {0x4221F8C, 0x4221F94} & after:
        raise Failure("the 0x10b load or branch is reachable after 0x4221f9a")
    if direct != {va: t for va, t in CALLS.items() if CORE <= va < EXTENTS[CORE]}:
        raise Failure("direct calls after 0x4221f9a differ: %s" % sorted(map(hex, direct)))
    if not set(indirect.values()) <= set(slots):
        raise Failure("unexpected slots after 0x4221f9a: %s" % sorted(map(hex, indirect.values())))
    tail = [owner[va] for va in sorted(owner) if 0x3C35961 <= va < 0x3C359A7]
    if (any(row.op in ("jcc", "jmp", "jmpi", "calli") for row in tail) or tail[-1].op != "ret"
            or [(row.va, row.target) for row in tail if row.op == "call"] != [(0x3C35988, 0x4225A30)]):
        raise Failure("0x3c35961..0x3c359a6 is not one straight-line block calling only 0x4225a30")
    past = sorted({hex(core[va].target) for va in after if core[va].op == "jcc" and core[va].target > CORE_RET})
    return dict(instructions=len(rows), reachable=len(after), direct=len(direct), indirect=len(indirect),
                slots=sorted({hex(v) for v in indirect.values()}), past=past)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    census = check_static(image)
    text, problems = derive(image)
    if problems:
        raise Failure("; ".join(problems))
    if args.write:
        TABLE.write_text(text)
    elif TABLE.read_text() != text:
        raise Failure("commit.tsv differs from the derived table")
    for name, va, old, new in CONTROLS:
        mutated, _ = derive(image, {va + i: byte for i, byte in enumerate(run_of(new))})
        changed_rows = [a.split("\t")[0] for a, b in zip(text.splitlines(), mutated.splitlines()) if a != b]
        if not changed_rows:
            raise Failure("control %s left the table unchanged" % name)
        missed = sorted(set(MUST_CHANGE.get(name, ())) - set(changed_rows))
        if missed:
            raise Failure("control %s left %s unchanged" % (name, ", ".join(missed)))
        print("control %-24s %#x %s -> %s: %d rows changed" % (name, va, shown(old), shown(new), len(changed_rows)))
    try:
        run(image, dict(BASE), {}, uncovered=("dlg",))
        raise Failure("the whole-heap check missed the new delegation row once dlg is not compared")
    except Halt as error:
        print("whole-heap control: %s" % error)
    body = [line.split("\t") for line in text.splitlines()[1:]]
    reported = [row[0] for row in body if row[COLUMNS.index("reports")] != "-"]
    print("target %s" % SHA256)
    print("FDE extents %d, witnesses %d, call sites %d, Locations %d, %d instructions decoded"
          % (len(EXTENTS), len(WITNESS), len(CALLS), len(LOCATIONS), census["instructions"]))
    print("after 0x4221f9a: %d reachable instructions, one ret 0x42226e9, 16-bit instructions 0x42226ce and "
          "0x42226d2 only, %d direct calls, %d slot calls through %s"
          % (census["reachable"], census["direct"], census["indirect"], ", ".join(census["slots"])))
    print("branches past the ret: %s" % ", ".join(census["past"]))
    print("panic %#x (%r, %s:%d:%d) from %s" % (PANIC_SITE, PANIC_TEXT[1].decode(), *LOCATIONS[0x647DC88],
                                              ", ".join(map(hex, PANIC_BRANCHES))))
    print("0x3c35961..0x3c359a6: straight line, call 0x4225a30, movw $0x1a2,(%rbx), ret")
    print("scenarios %d, all 0x1a2 with one debit store at the +0x228 row value; reporter called in %s"
          % (len(body), ", ".join(reported)))
    calls = COLUMNS.index("calls")
    print("allocator and drop calls: %s" % "; ".join("%s %s" % (row[0], row[calls]) for row in body if row[calls] != "-"))
    print("controls detected %d/%d" % (len(CONTROLS), len(CONTROLS)))
    print("commit.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
