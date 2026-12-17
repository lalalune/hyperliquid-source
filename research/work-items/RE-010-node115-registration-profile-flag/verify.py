#!/usr/bin/env python3
"""RE-010 #3919: node #115 registration stores the action's delegation-disable byte in the +0xd0 profile row that
delegate_or_undelegate 0x3c34fd0 refuses on.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* exact FDE extents of the owner 0x2c77640, the action clone 0x2cd8480, the registration callee 0x3c3d480, the
  profile wrapper 0x3c3a700, the primitive profile check 0x469b540, the profile insert 0x3cdd700, the 0x70-byte ring
  search 0x4554cb0, insert 0x4549ea0 and row move 0x4577ce0, the retained-signer search 0x455a9e0 and the ledger call
  0x3c34fd0; the R_X86_64_RELATIVE targets of the slots 0x64e7f10 (0x3c3d480) and 0x64e9650 (0x469b540); the raw
  bytes of every instruction that carries byte +0x50 from the action into the profile row, and of the owner's and the
  delegate's tests of that byte;
* the table in flag.tsv: per scenario an action is cloned by 0x2cd8480 (as at the owner's call 0x2c77a08), the clone is
  registered by 0x3c3d480 with 0x3c3a700, 0x469b540, 0x3cdd700, the 0x70-byte ring helpers, 0x455a9e0 and the +0x10 and
  +0x288 helpers of RE-010-node115-validator-registration-rows all run as real code, and 0x3c34fd0 is then run on the
  resulting state for a second delegator in mode 2, with flag word 0 (lockup) and 1 (no lockup), up to 0x3c355e1
  ("front-passed") or its refusal. Stubs: the allocator slot 0x64df480, memcpy, memmove, memcmp and the deallocator
  (their contracts), the per-chain set accessor 0x46f3fc0 behind slot 0x64e5be8 (an empty set) and the history lookup
  0x3be6f50 (a row);
* corruption controls: each patched byte must change the table.

Without --write the derived table must equal flag.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-registration-profile-flag/verify.py [--write]
"""

import argparse
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, SHA256, Halt, Machine, decode_range, load_image,
)

TABLE = HERE / "flag.tsv"

OWNER, CLONE_FN, REG, WRAPPER, PRIMITIVE = 0x2C77640, 0x2CD8480, 0x3C3D480, 0x3C3A700, 0x469B540
PROFILE_INSERT, PROFILE_SEARCH, PROFILE_RING_INSERT, PROFILE_MOVE = 0x3CDD700, 0x4554CB0, 0x4549EA0, 0x4577CE0
SIGNER_SEARCH, DELEGATE = 0x455A9E0, 0x3C34FD0
EXTENTS = {OWNER: 0x2C77BA5, CLONE_FN: 0x2CD871F, REG: 0x3C3F412, WRAPPER: 0x3C3ADF5, PRIMITIVE: 0x469B725,
           PROFILE_INSERT: 0x3CDDD4A, PROFILE_SEARCH: 0x4554E77, PROFILE_RING_INSERT: 0x4549FDE,
           PROFILE_MOVE: 0x4577F16, SIGNER_SEARCH: 0x455ABA7, DELEGATE: 0x3C35A0E}
# The +0x10 and +0x288 helpers RE-010-node115-validator-registration-rows interprets as real code.
ACTIVE_INSERT, ACTIVE_ENTRY, ACTIVE_SEARCH, ACTIVE_RING_INSERT, ACTIVE_WRAP = (
    0x4225B80, 0x3CCA750, 0x4557AD0, 0x454D470, 0x4574800)
RUNTIME_SEARCH, RUNTIME_RING_INSERT, RUNTIME_WRAP, REPLACE = 0x4555050, 0x454A910, 0x4575F60, 0x3F1A500
REGISTER_REAL = frozenset({WRAPPER, PRIMITIVE, PROFILE_INSERT, PROFILE_SEARCH, PROFILE_RING_INSERT, PROFILE_MOVE,
                           SIGNER_SEARCH, ACTIVE_INSERT, ACTIVE_ENTRY, ACTIVE_SEARCH, ACTIVE_RING_INSERT, ACTIVE_WRAP,
                           RUNTIME_SEARCH, RUNTIME_RING_INSERT, RUNTIME_WRAP, REPLACE})
DELEGATE_REAL = frozenset({ACTIVE_SEARCH, PROFILE_SEARCH, RUNTIME_SEARCH})
HISTORY, FRONT_EXIT = 0x3BE6F50, 0x3C355E1
WATCH = {WRAPPER: "wrapper", PRIMITIVE: "primitive", SIGNER_SEARCH: "signer_search", ACTIVE_INSERT: "active_insert",
         PROFILE_INSERT: "profile_insert", PROFILE_RING_INSERT: "profile_ring_insert",
         RUNTIME_RING_INSERT: "runtime_ring_insert"}

REG_SLOT, PRIMITIVE_SLOT, EXEMPT_SLOT = 0x64E7F10, 0x64E9650, 0x64E5BE8
ALLOC_SLOT, DEALLOC_SLOT = 0x64DF480, 0x64DF4A0
RELATIVE_SLOTS = {REG_SLOT: REG, PRIMITIVE_SLOT: PRIMITIVE, EXEMPT_SLOT: 0x46F3FC0, ALLOC_SLOT: 0x6355830,
                  DEALLOC_SLOT: 0x635DE30}
# Panic, grow and error slots: resolved to their targets, so reaching one halts as an unmodelled call.
OTHER_SLOTS = (0x64EAD28, 0x64EAD60, 0x64EAE40, 0x64DF498, 0x64DF4C0, 0x64DF6B8, 0x64DF770, 0x64DF9F0)
MEMCPY_SLOT, MEMMOVE_SLOT, MEMCMP_SLOT, ONCE = 0x64DF508, 0x64DF568, 0x64DFB50, 0x64F01D8
MEMCPY_STUB, MEMMOVE_STUB, MEMCMP_STUB = 0x7700000100, 0x7700000200, 0x7700000300   # synthetic import addresses

CALLS = {0x2C77A08: CLONE_FN, 0x3C3D85F: WRAPPER, 0x3C3D96F: PROFILE_INSERT, 0x3CDD807: PROFILE_SEARCH,
         0x3CDD8FF: PROFILE_RING_INSERT, 0x3C3AD4B: SIGNER_SEARCH, 0x3C35448: PROFILE_SEARCH}
WITNESS = {
    0x2C778C8: "80795000",                  # cmpb $0x0,0x50(%rcx)        owner: action +0x50 (0x10c when set)
    0x2C778D2: "6641c704240c01",            # movw $0x10c,(%r12)
    0x2C77A05: "4889ce",                    # mov %rcx,%rsi               the action ...
    0x2C77A08: "e8730a0600",                # call 0x2cd8480              ... is cloned into rsp+0xf0
    0x2C77A39: "4989d9",                    # mov %rbx,%r9                the clone is the sixth argument
    0x2C77A3C: "ff15ce048703",              # call *0x64e7f10             registration (RELATIVE -> 0x3c3d480)
    0x2CD8554: "410fb64650",                # movzbl 0x50(%r14),%eax      clone: action +0x50 ...
    0x2CD8598: "884350",                    # mov %al,0x50(%rbx)          ... to clone +0x50
    0x3C3D491: "4d89ce",                    # mov %r9,%r14                registration keeps the clone
    0x3C3D859: "4d89f0",                    # mov %r14,%r8                and hands it to the wrapper
    0x3C3A720: "498b4050",                  # mov 0x50(%r8),%rax          wrapper: profile +0x50 ...
    0x3C3A724: "4889842470010000",          # mov %rax,0x170(%rsp)        ... into its copy at rsp+0x120
    0x3C3A869: "488db42420010000",          # lea 0x120(%rsp),%rsi
    0x3C3A877: "ff15d3ed8a02",              # call *0x64e9650             primitive check (RELATIVE -> 0x469b540)
    0x469B656: "498b4650",                  # mov 0x50(%r14),%rax         primitive: input +0x50 ...
    0x469B65A: "48894358",                  # mov %rax,0x58(%rbx)         ... to output +0x58 (profile +0x50)
    0x469B68A: "66c703a201",                # movw $0x1a2,(%rbx)
    0x3C3A890: "488b8424e8000000",          # mov 0xe8(%rsp),%rax         wrapper: shift the profile down 8 ...
    0x3C3A8FE: "48898424e0000000",          # mov %rax,0xe0(%rsp)
    0x3C3AD55: "488b8424e0000000",          # mov 0xe0(%rsp),%rax         ... and return it at output +0x58
    0x3C3AD5D: "48894358",                  # mov %rax,0x58(%rbx)
    0x3C3D874: "488b8424a8000000",          # mov 0xa8(%rsp),%rax         registration: output +0x58 ...
    0x3C3D8DB: "48898424b0020000",          # mov %rax,0x2b0(%rsp)        ... to the profile at rsp+0x260
    0x3C3D935: "498db424d0000000",          # lea 0xd0(%r12),%rsi         the +0xd0 map
    0x3C3D962: "488d8c2460020000",          # lea 0x260(%rsp),%rcx        the validated profile
    0x3CDD8E5: "488b4050",                  # mov 0x50(%rax),%rax         insert (miss): profile +0x50 ...
    0x3CDD8E9: "4889442478",                # mov %rax,0x78(%rsp)         ... to row +0x68 (row at rsp+0x10)
    0x3CDDBF6: "488b4750",                  # mov 0x50(%rdi),%rax         insert (hit): profile +0x50 ...
    0x3CDDAEF: "49894550",                  # mov %rax,0x50(%r13)         ... to the row value +0x50
    0x4549F62: "496bc770",                  # imul $0x70,%r15,%rax        0x70-byte ring rows
    0x4549F76: "0f114050",                  # movups %xmm0,0x50(%rax)     row bytes 0x50..0x60
    0x3C3517C: "f644244001",                # testb $0x1,0x40(%rsp)       delegate: flag word bit 0 ...
    0x3C35189: "0f8503030000",              # jne 0x3c35492               ... skips the profile check
    0x3C3518F: "498b9dd0000000",            # mov 0xd0(%r13),%rbx         the +0xd0 map
    0x3C35474: "486bca70",                  # imul $0x70,%rdx,%rcx
    0x3C3547C: "4983c618",                  # add $0x18,%r14              value = row + 0x18
    0x3C35487: "41807e5001",                # cmpb $0x1,0x50(%r14)        value +0x50 == 1 ...
    0x3C3548C: "0f8440010000",              # je 0x3c355d2
    0x3C355D7: "66c7000c01",                # movw $0x10c,(%rax)          ... refuses 0x10c
}
CONTROLS = (
    ("clone_reads_0x4f", 0x2CD8558, 0x50, 0x4F),            # movzbl 0x50(%r14) -> 0x4f(%r14)
    ("primitive_reads_0x48", 0x469B659, 0x50, 0x48),        # mov 0x50(%r14) -> 0x48(%r14)
    ("wrapper_returns_0xd8", 0x3C3AD59, 0xE0, 0xD8),        # mov 0xe0(%rsp) -> 0xd8(%rsp)
    ("registration_moves_0xa0", 0x3C3D878, 0xA8, 0xA0),     # mov 0xa8(%rsp) -> 0xa0(%rsp)
    ("insert_reads_0x48", 0x3CDD8E8, 0x50, 0x48),           # mov 0x50(%rax) -> 0x48(%rax), miss path
    ("replace_reads_0x48", 0x3CDDBF9, 0x50, 0x48),          # mov 0x50(%rdi) -> 0x48(%rdi), hit path
    ("delegate_test_inverted", 0x3C3548D, 0x84, 0x85),      # je -> jne
    ("no_lockup_skip_inverted", 0x3C3518A, 0x85, 0x84),     # jne -> je
)

STATE = HEAP_BASE + 0x1000
OUT, OUT2 = HEAP_BASE + 0x3000, HEAP_BASE + 0x3080
TIME_AT, USER_AT = HEAP_BASE + 0x3100, HEAP_BASE + 0x3200
ACTION, CLONE, BLOCK, HIST = HEAP_BASE + 0x3300, HEAP_BASE + 0x3400, HEAP_BASE + 0x3500, HEAP_BASE + 0x3600
EXEMPT = HEAP_BASE + 0x3680                   # {root 0, height 0}: an empty set
NAME_SRC, DESC_SRC = HEAP_BASE + 0x3700, HEAP_BASE + 0x3780
ACTIVE_BUF, PROFILE_BUF, RUNTIME_BUF, SIGNER_BUF = (HEAP_BASE + 0x10000, HEAP_BASE + 0x18000, HEAP_BASE + 0x20000,
                                                    HEAP_BASE + 0x28000)
OLD_STRINGS, ALLOC_AREA = HEAP_BASE + 0x30000, HEAP_BASE + 0x40000
STATE_SIZE, RECORD, PROFILE_SIZE, ROW = 0x300, 0x70, 0x58, 0x70
NICHE = 0x8000000000000000
CHAIN = 3
CLOCK = 0x1234
AMOUNT = 500

USER = bytes(range(0x31, 0x45))
USER2 = bytes(range(0x61, 0x75))
SIGNER = bytes([0x99]) * 20
TIME = (0x4D2C).to_bytes(4, "little") + (0x5265).to_bytes(4, "little") + (0x1DCD6500).to_bytes(4, "little")
NAME, DESC = b"validator", b"self-delegation replay"


def u64(value):
    return value.to_bytes(8, "little")


def neighbour(index, high, flag):
    """Another validator's 0x70-byte profile row: key, 4 pad bytes, a 0x58-byte profile with no string buffers, a
    distinct IP (10.0.0.x) and signer, and the given disable byte."""
    key = bytes([0x90 if high else 0x01, index]) + bytes(18)
    value = (u64(0) + u64(1) + u64(0) + u64(0) + u64(1) + u64(0) + u64(100) + bytes([10, 0, 0, index + 1])
             + bytes([0xA0 + index]) * 20 + bytes([flag]) + bytes(7))
    return key, value


def stale_user_row(flag):
    """A profile row the user already has: owned strings (freed on replacement), the user's signer, a public IP."""
    value = (u64(3) + u64(OLD_STRINGS) + u64(3) + u64(4) + u64(OLD_STRINGS + 0x10) + u64(4) + u64(250)
             + bytes([1, 1, 1, 1]) + SIGNER + bytes([flag]) + bytes(7))
    return USER, value


# profiles: (cap, head, rows below the user, rows above it, stale user row flag or None, neighbour flag)
BASE = dict(flag=0, profiles=(4, 0, 0, 0, None, 0))
SCENARIOS = (
    ("flag0_profiles_empty", {}),
    ("flag1_profiles_empty", dict(flag=1)),
    ("flag1_between_clear_rows", dict(flag=1, profiles=(4, 0, 1, 1, None, 0))),
    ("flag0_between_flagged_rows", dict(flag=0, profiles=(4, 0, 1, 1, None, 1))),
    ("flag1_wrapped", dict(flag=1, profiles=(4, 3, 1, 1, None, 0))),
    ("flag0_replaces_flagged_row", dict(flag=0, profiles=(4, 0, 1, 1, 1, 0))),
    ("flag1_replaces_clear_row", dict(flag=1, profiles=(4, 2, 1, 1, 0, 0))),
)
COLUMNS = ("scenario", "flag", "profiles", "clone", "register", "profile_row", "delegate_lockup",
           "delegate_no_lockup", "calls")


class Failure(Exception):
    pass


class FrontPassed(Exception):
    pass


class Tracing(Machine):
    """Records watched entries during registration and stops the delegate run at 0x3c355e1."""

    def step(self, row):
        if self.phase == "register":
            name = WATCH.get(row.va)
            if name is not None:
                self.events.append(name)
        elif self.phase == "delegate" and row.va == FRONT_EXIT:
            raise FrontPassed()
        return super().step(row)


def ring_rows(mem, header_at, stride):
    cap, ptr, head, length = (mem.read(header_at + 8 * i, 8) for i in range(4))
    return [mem.bytes_at(ptr + ((head + i) % cap) * stride, stride) for i in range(length)]


def run(image, case, patches):
    m = Tracing(image, patches)
    mem = m.memory
    mem.reset()
    m.phase, m.events = "clone", []
    events, problems = m.events, []
    mem.statics.update(RELATIVE_SLOTS)
    relative = image.relative()
    mem.statics.update({slot: relative[slot] for slot in OTHER_SLOTS})
    mem.statics.update({MEMCPY_SLOT: MEMCPY_STUB, MEMMOVE_SLOT: MEMMOVE_STUB, MEMCMP_SLOT: MEMCMP_STUB, ONCE: 0})
    allocated = []

    def alloc(mm):
        size = mm.regs[RDI]
        at = ALLOC_AREA + 0x100 * len(allocated)
        allocated.append(size)
        events.append("alloc:%d" % size)
        mm.regs[RAX] = at

    def memcpy(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        events.append("memcpy:%d" % mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def memmove(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        events.append("memmove:%#x" % mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def memcmp(mm):
        count = mm.regs[RDX]
        left, right = mem.bytes_at(mm.regs[RDI], count), mem.bytes_at(mm.regs[RSI], count)
        mm.regs[RAX] = 0 if left == right else 1 if left > right else 0xFFFFFFFF

    def dealloc(mm):
        events.append("dealloc:%d" % mm.regs[RSI])

    def exempt(mm):
        if mm.regs[RDI] & 0xFF != CHAIN:
            problems.append("exempt-set chain")
        events.append("exempt_set")
        mm.regs[RAX] = EXEMPT

    def history(mm):
        if mm.regs[RDI] != STATE + 0x48 or mm.regs[RSI] != CLOCK:
            problems.append("history arguments")
        mm.regs[RAX] = HIST

    m.slots = {RELATIVE_SLOTS[ALLOC_SLOT]: alloc, RELATIVE_SLOTS[DEALLOC_SLOT]: dealloc,
               RELATIVE_SLOTS[EXEMPT_SLOT]: exempt, MEMCPY_STUB: memcpy, MEMMOVE_STUB: memmove, MEMCMP_STUB: memcmp}

    # The register variant of CValidatorAction: name, description, commission, IP, signer, disable byte, initial
    # amount, jail-skip byte. Padding bytes are 0xee so a copy of them would show.
    mem.put_bytes(NAME_SRC, NAME)
    mem.put_bytes(DESC_SRC, DESC)
    action = (u64(len(NAME)) + u64(NAME_SRC) + u64(len(NAME)) + u64(len(DESC)) + u64(DESC_SRC) + u64(len(DESC))
              + u64(100) + bytes([8, 8, 4, 4]) + SIGNER + bytes([case["flag"]]) + bytes([0xEE]) * 7 + u64(0)
              + bytes([1]) + bytes([0xEE]) * 7)
    mem.put_bytes(ACTION, action)
    mem.put_bytes(EXEMPT, bytes(16))
    m.run(CLONE_FN, {RDI: CLONE, RSI: ACTION})
    clone = mem.bytes_at(CLONE, 0x68)
    strings = all(int.from_bytes(clone[at:at + 8], "little") == len(text)
                  and int.from_bytes(clone[at + 16:at + 24], "little") == len(text)
                  and mem.bytes_at(int.from_bytes(clone[at + 8:at + 16], "little"), len(text)) == text
                  for at, text in ((0x00, NAME), (0x18, DESC)))
    fields = clone[0x30:0x51] == action[0x30:0x51] and clone[0x58:0x61] == action[0x58:0x61]
    clone_text = "flag=%#x %s" % (clone[0x50], "copy" if strings and fields else "copy!")

    # Staking state: +0x10 active ring, +0xd0 profile ring, +0x1e8 retained signers, +0x288 runtime ring, all
    # rings with spare capacity; the clock word +0x80 for the delegate's history lookup.
    mem.put_bytes(STATE, bytes(STATE_SIZE))
    for header, buffer in ((0x10, ACTIVE_BUF), (0x1E8, SIGNER_BUF), (0x288, RUNTIME_BUF)):
        for index, word in enumerate((4, buffer, 0, 0)):
            mem.write(STATE + header + 8 * index, 8, word)
    cap, head, below, above, stale, neighbour_flag = case["profiles"]
    rows = [neighbour(i, False, neighbour_flag) for i in range(below)]
    rows += [neighbour(i, True, neighbour_flag) for i in range(above)]
    if stale is not None:
        rows.append(stale_user_row(stale))
    rows.sort()
    for index, (k, v) in enumerate(rows):
        mem.put_bytes(PROFILE_BUF + ROW * ((head + index) % cap), k + bytes(4) + v)
    for index, word in enumerate((cap, PROFILE_BUF, head, len(rows))):
        mem.write(STATE + 0xD0 + 8 * index, 8, word)
    mem.write(STATE + 0x80, 8, CLOCK)
    mem.write(HIST, 8, 7)
    mem.put_bytes(TIME_AT, TIME)
    mem.put_bytes(USER_AT, USER)
    others_before = [r for r in ring_rows(mem, STATE + 0xD0, ROW) if r[:20] != USER]

    m.phase, m.real = "register", REGISTER_REAL
    mem.put_bytes(OUT, bytes([0xA5]) * RECORD)
    if m.run(REG, {RDI: OUT, RSI: STATE, RDX: CHAIN, RCX: TIME_AT, R8: USER_AT, R9: CLONE}) != OUT:
        problems.append("registration return value")
    register = "%#x" % mem.read(OUT, 2)
    calls = ";".join(events)

    after = ring_rows(mem, STATE + 0xD0, ROW)
    hits = [i for i, r in enumerate(after) if r[:20] == USER]
    if hits:
        value = after[hits[0]][0x18:0x70]
        rest = [r for r in after if r[:20] != USER]
        in_order = [r[:20] for r in after] == sorted(r[:20] for r in after)
        profile_row = "user@%d +0x50=%#x value=%s others %s%s" % (
            hits[0], value[0x50], "clone" if value == clone[:PROFILE_SIZE] else "other",
            "kept" if rest == others_before else "changed", "" if in_order else " unsorted")
    else:
        profile_row = "user absent"

    m.phase, m.real, m.calls = "delegate", DELEGATE_REAL, {HISTORY: history}
    results = []
    for flag_word in (0, 1):
        before = (mem.bytes_at(STATE, STATE_SIZE), mem.bytes_at(PROFILE_BUF, ROW * cap),
                  mem.bytes_at(ACTIVE_BUF, 0x28 * 4), mem.bytes_at(RUNTIME_BUF, 0x30 * 4))
        mem.put_bytes(BLOCK, u64(2) + u64(flag_word) + u64(AMOUNT) + TIME + USER2 + USER + bytes([CHAIN])
                      + bytes(3))
        mem.put_bytes(OUT2, bytes(RECORD))
        try:
            m.run(DELEGATE, {RDI: OUT2, RSI: STATE, RDX: BLOCK})
            results.append("%#x" % mem.read(OUT2, 2))
        except FrontPassed:
            results.append("front-passed")
        if (mem.bytes_at(STATE, STATE_SIZE), mem.bytes_at(PROFILE_BUF, ROW * cap),
                mem.bytes_at(ACTIVE_BUF, 0x28 * 4), mem.bytes_at(RUNTIME_BUF, 0x30 * 4)) != before:
            problems.append("delegate front wrote state (flag word %d)" % flag_word)
    return dict(clone=clone_text, register=register, profile_row=profile_row, delegate_lockup=results[0],
                delegate_no_lockup=results[1], calls=calls), problems


def show_profiles(value):
    cap, head, below, above, stale, neighbour_flag = value
    text = "ring:cap=%d:head=%d:below=%d:above=%d" % (cap, head, below, above)
    if below or above:
        text += ":others_flag=%d" % neighbour_flag
    if stale is not None:
        text += ":user_flag=%d" % stale
    return text


def derive(image, patches=None):
    lines, problems = ["\t".join(COLUMNS)], []
    for name, overrides in SCENARIOS:
        case = dict(BASE, **overrides)
        try:
            observed, issues = run(image, case, patches or {})
            problems += ["%s: %s" % (name, issue) for issue in issues]
        except Halt as error:
            observed = dict(clone="-", register="halt", profile_row="-", delegate_lockup="-", delegate_no_lockup="-",
                            calls=str(error).replace("\t", " "))
            problems.append("%s: halt" % name)
        case.update(observed)
        values = [name, str(case["flag"]), show_profiles(case["profiles"])]
        values += [case[column] for column in COLUMNS[3:]]
        lines.append("\t".join(values))
    return "\n".join(lines) + "\n", problems


def check_static(image):
    for start, end in EXTENTS.items():
        if image.exact_fde(start) != (start, end):
            raise Failure("FDE %#x does not end at %#x" % (start, end))
    relative = image.relative()
    for slot in (REG_SLOT, PRIMITIVE_SLOT, EXEMPT_SLOT, ALLOC_SLOT, DEALLOC_SLOT):
        if relative.get(slot) != RELATIVE_SLOTS[slot]:
            raise Failure("slot %#x is not RELATIVE to %#x" % (slot, RELATIVE_SLOTS[slot]))
    rows = {}
    for start, end in EXTENTS.items():
        rows.update({row.va: row for row in decode_range(image, start, end)})
    for va, raw in WITNESS.items():
        if va not in rows or rows[va].data.hex() != raw:
            raise Failure("instruction bytes at %#x differ from %s" % (va, raw))
    for va, target in CALLS.items():
        if rows[va].op != "call" or rows[va].target != target:
            raise Failure("call site %#x does not reach %#x" % (va, target))
    for name, va, old, _ in CONTROLS:
        at = max(start for start in rows if start <= va)
        if rows[at].data[va - at] != old:
            raise Failure("control %s: byte at %#x is not %#x" % (name, va, old))
    return sum(1 for va in rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    count = check_static(image)
    text, problems = derive(image)
    if problems:
        raise Failure("; ".join(problems))
    if args.write:
        TABLE.write_text(text)
    elif TABLE.read_text() != text:
        raise Failure("flag.tsv differs from the derived table")
    for name, va, old, new in CONTROLS:
        mutated, _ = derive(image, {va: new})
        changed = sum(1 for a, b in zip(text.splitlines(), mutated.splitlines()) if a != b)
        if not changed:
            raise Failure("control %s left the table unchanged" % name)
        print("control %-24s %#x %#04x -> %#04x: %d rows changed" % (name, va, old, new, changed))
    body = [line.split("\t") for line in text.splitlines()[1:]]
    refused = [row[0] for row in body if row[COLUMNS.index("delegate_lockup")] == "0x10c"]
    print("target %s" % SHA256)
    print("FDE extents %d (%d instructions), witnesses %d, call sites %d" % (len(EXTENTS), count, len(WITNESS),
                                                                         len(CALLS)))
    print("scenarios %d; lockup delegation refused 0x10c in %s" % (len(body), ", ".join(refused)))
    print("controls detected %d/%d" % (len(CONTROLS), len(CONTROLS)))
    print("flag.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
