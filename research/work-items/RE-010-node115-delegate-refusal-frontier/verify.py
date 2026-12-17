#!/usr/bin/env python3
"""RE-010 #3919: node #115 delegate_or_undelegate 0x3c34fd0, mode-2 front checks up to 0x3c355e1.

Static only. The pinned ELF is read and 0x3c34fd0 is interpreted by tools/x86_115.py; it is never executed.
Re-derives every claim of README.md:

* exact FDE extents of 0x3c34fd0, the three ring searches 0x4557ad0 / 0x4554cb0 / 0x4555050, the history lookup
  0x3be6f50 and its helper 0x35c1a40, and the raw bytes of every instruction a control patches;
* a store census of those five callees: no instruction stores to memory other than their own stack frame, except
  0x35c1a40's stores through its output pointer (rdi, copied to rax at 0x35c1a46 and never rewritten);
* the decision table in vectors.tsv: 0x3c34fd0 is interpreted from its entry with the searches and the history
  lookup stubbed by their contracts (RE-009-quantities-map-entry-115 runs the searches as real code: rax 0 found,
  1 missing, rdx the logical index); every memory write outside the stack is logged; a run that reaches 0x3c355e1
  (the first instruction after the last front check) stops there as "front-passed";
* corruption controls: each patched branch must change the table.

Without --write the derived table must equal vectors.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-delegate-refusal-frontier/verify.py [--write]
"""

import argparse
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, RAX, RDI, RDX, RSI, RSP, SHA256, STACK_TOP, Halt, Machine, decode_range, load_image,
)

VECTORS = HERE / "vectors.tsv"
OWNER, OWNER_END = 0x3C34FD0, 0x3C35A0E
FRONT_EXIT = 0x3C355E1
SEARCH_ACTIVE, HISTORY, SEARCH_PROFILE, SEARCH_RUNTIME, HELPER = (
    0x4557AD0, 0x3BE6F50, 0x4554CB0, 0x4555050, 0x35C1A40)
EXTENTS = {OWNER: OWNER_END, SEARCH_ACTIVE: 0x4557CBC, HISTORY: 0x3BE71FC, SEARCH_PROFILE: 0x4554E77,
           SEARCH_RUNTIME: 0x455524D, HELPER: 0x35C1C18}
MEMCMP_SLOT, MEMCMP_STUB = 0x64DFB50, 0x7700000100       # GLOB_DAT memcmp; stub address is synthetic
WITNESS = {
    0x3C3505B: "0f81bc000000",      # jno 0x3c3511d        +0x10 is a ring unless its first word is the niche
    0x3C35068: "0f84bd000000",      # je 0x3c3512b         null tree root: 0x95
    0x3C35121: "e8aa299200",        # call 0x4557ad0       ring search of +0x10 (key: block +0x38)
    0x3C35129: "740f",              # je 0x3c3513a         found continues
    0x3C35130: "66c7009500",        # movw $0x95,(%rax)
    0x3C35145: "e8061efbff",        # call 0x3be6f50       history lookup (state+0x48, [state+0x80])
    0x3C3514D: "0f842c010000",      # je 0x3c3527f         null row: 0x9b
    0x3C35284: "66c7009b00",        # movw $0x9b,(%rax)
    0x3C35168: "4983fc02",          # cmp $0x2,%r12        mode word
    0x3C3517C: "f644244001",        # testb $0x1,0x40(%rsp) flag word bit 0
    0x3C35189: "0f8503030000",      # jne 0x3c35492        set: skip the profile check only
    0x3C35448: "e863f89100",        # call 0x4554cb0       profile ring search (+0xd0, stride 0x70)
    0x3C35487: "41807e5001",        # cmpb $0x1,0x50(%r14) profile flag
    0x3C3548C: "0f8440010000",      # je 0x3c355d2         -> 0x10c
    0x3C35587: "e8c4fa9100",        # call 0x4555050       runtime ring search (+0x288, stride 0x30)
    0x3C3558E: "0f8597fbffff",      # jne 0x3c3512b        missing: 0x95
    0x3C3559B: "0f838afbffff",      # jae 0x3c3512b        index past len: 0x95
    0x3C355CB: "41807f1800",        # cmpb $0x0,0x18(%r15) runtime flag
    0x3C355D0: "740f",              # je 0x3c355e1
    0x3C355D7: "66c7000c01",        # movw $0x10c,(%rax)
}
# Every call of 0x3c34fd0: direct sites -> targets, and the register-indirect memcmp sites of its inline tree searches.
CALLS = {0x3C35121: 0x4557AD0, 0x3C35145: 0x3BE6F50, 0x3C352A0: 0x3CD7640, 0x3C35330: 0x4221510,
         0x3C35372: 0x42258D0, 0x3C353CE: 0x3903D90, 0x3C35448: 0x4554CB0, 0x3C35587: 0x4555050,
         0x3C35640: 0x3900830, 0x3C35655: 0x4556850, 0x3C357A1: 0x4557AD0, 0x3C357F0: 0x4555050,
         0x3C35845: 0x3CC6990, 0x3C35855: 0x3CC6020, 0x3C358AD: 0x3CD7640, 0x3C35950: 0x4221F40,
         0x3C35988: 0x4225A30}
INDIRECT = (0x3C350C1, 0x3C35221, 0x3C35521, 0x3C35731)
CONTROLS = (
    ("active_found_inverted", 0x3C35129, 0x75),      # je -> jne
    ("history_null_inverted", 0x3C3514E, 0x85),      # je -> jne
    ("no_lockup_skip_inverted", 0x3C3518A, 0x84),    # jne -> je
    ("profile_flag_inverted", 0x3C3548D, 0x85),      # je -> jne
    ("runtime_missing_inverted", 0x3C3558F, 0x84),   # jne -> je
    ("runtime_flag_inverted", 0x3C355D0, 0x75),      # je -> jne
)

STATE = HEAP_BASE + 0x1000
BLOCK = HEAP_BASE + 0x4000
OUT = HEAP_BASE + 0x6000
PROFILES = HEAP_BASE + 0x8000        # ring of 0x70-byte rows, value at +0x18, flag at value +0x50
RUNTIME = HEAP_BASE + 0x9000         # ring of 0x30-byte rows, value at +0x14, flag at value +0x18
HIST = HEAP_BASE + 0xA000
NICHE = 0x8000000000000000
CLOCK = 0x1234
CANARY, RECORD = 0xA5, 0x70
USER_BYTES, VALIDATOR_BYTES = bytes(range(0x31, 0x45)), bytes(range(0x61, 0x75))
STACK_LOW = STACK_TOP - 0x200000

BASE = dict(active="found", history="row", flagword=0, profile="found", profile_index=0, profile_flag=0,
            runtime="found", runtime_index=0, runtime_flag=0)
SCENARIOS = (
    ("all_pass", {}),
    ("active_ring_missing", dict(active="missing")),
    ("active_tree_null_root", dict(active="tree_null")),
    ("history_missing", dict(history="null")),
    ("profile_disabled", dict(profile_flag=1)),
    ("profile_flag_2", dict(profile_flag=2)),
    ("profile_missing", dict(profile="missing", profile_flag=1)),
    ("profile_index_past_len", dict(profile_index=1, profile_flag=1)),
    ("no_lockup_profile_disabled", dict(flagword=1, profile_flag=1)),
    ("runtime_missing", dict(runtime="missing")),
    ("runtime_index_past_len", dict(runtime_index=1)),
    ("runtime_disabled", dict(runtime_flag=1)),
    ("runtime_flag_0x80", dict(runtime_flag=0x80)),
    ("no_lockup_runtime_disabled", dict(flagword=1, runtime_flag=1)),
    ("profile_and_runtime_disabled", dict(profile_flag=1, runtime_flag=1)),
)
COLUMNS = ("scenario",) + tuple(BASE) + ("result", "out_written", "state_writes", "events")


class Failure(Exception):
    pass


class FrontPassed(Exception):
    pass


class Stopping(Machine):
    def step(self, row):
        if row.va == FRONT_EXIT:
            raise FrontPassed()
        return super().step(row)


def spans(offsets):
    if not offsets:
        return "-"
    parts, start, prev = [], offsets[0], offsets[0]
    for value in offsets[1:] + [None]:
        if value is not None and value == prev + 1:
            prev = value
            continue
        parts.append("%d" % start if start == prev else "%d-%d" % (start, prev))
        if value is not None:
            start = prev = value
    return ",".join(parts)


def run(image, case, patches, poke=False):
    m = Stopping(image, patches)
    m.memory.reset()
    mem, events, writes = m.memory, [], []
    m.memory.statics[MEMCMP_SLOT] = MEMCMP_STUB
    if case["active"] == "tree_null":
        mem.write(STATE + 0x10, 8, NICHE)
        mem.write(STATE + 0x18, 8, 0)
    else:
        mem.write(STATE + 0x10, 8, 4)
    mem.write(STATE + 0x80, 8, CLOCK)
    for header, ring, stride in ((0xD0, PROFILES, 0x70), (0x288, RUNTIME, 0x30)):
        mem.write(STATE + header, 8, 4)             # ring capacity (not the niche)
        mem.write(STATE + header + 8, 8, ring)
        mem.write(STATE + header + 0x10, 8, 0)      # head
        mem.write(STATE + header + 0x18, 8, 1)      # one live row
        mem.put_bytes(ring, VALIDATOR_BYTES + bytes(stride - 20))
    mem.put_bytes(PROFILES + 0x18 + 0x50, bytes([case["profile_flag"]]))
    mem.put_bytes(RUNTIME + 0x14 + 0x18, bytes([case["runtime_flag"]]))
    mem.write(HIST, 8, 7)
    mem.write(BLOCK, 8, 2)                           # mode 2: delegate
    mem.write(BLOCK + 8, 8, case["flagword"])
    mem.write(BLOCK + 0x10, 8, 500)
    mem.put_bytes(BLOCK + 0x18, bytes(range(1, 13)))
    mem.put_bytes(BLOCK + 0x24, USER_BYTES)
    mem.put_bytes(BLOCK + 0x38, VALIDATOR_BYTES)
    mem.put_bytes(BLOCK + 0x4C, b"\x03")
    mem.put_bytes(OUT, bytes([CANARY]) * RECORD)

    def search(name, header, found, index):
        def hook(mm):
            ok = mm.regs[RDI] == STATE + header and mem.bytes_at(mm.regs[RSI], 20) == VALIDATOR_BYTES
            events.append(name + ("" if ok else "!args"))
            if poke:                                # logger control: a callee that writes the state
                mem.write(STATE + header + 0x18, 8, 2)
            mm.regs[RAX] = 0 if found == "found" else 1
            mm.regs[RDX] = index
            mm.keep_rdx = True
        return hook

    def history(mm):
        ok = mm.regs[RDI] == STATE + 0x48 and mm.regs[RSI] == CLOCK
        events.append("history" + ("" if ok else "!args"))
        mm.regs[RAX] = HIST if case["history"] == "row" else 0

    def memcmp(mm):
        count = mm.regs[RDX]
        left, right = mem.bytes_at(mm.regs[RDI], count), mem.bytes_at(mm.regs[RSI], count)
        events.append("cmp")
        mm.regs[RAX] = 0 if left == right else 1 if left > right else 0xFFFFFFFF

    m.calls = {SEARCH_ACTIVE: search("active", 0x10, case["active"], 0), HISTORY: history,
               SEARCH_PROFILE: search("profile", 0xD0, case["profile"], case["profile_index"]),
               SEARCH_RUNTIME: search("runtime", 0x288, case["runtime"], case["runtime_index"])}
    m.slots = {MEMCMP_STUB: memcmp}

    plain_write, plain_put = mem.write, mem.put_bytes

    def logged_write(addr, count, value):
        writes.append((addr, count))
        return plain_write(addr, count, value)

    def logged_put(addr, data):
        writes.append((addr, len(data)))
        return plain_put(addr, data)

    mem.write, mem.put_bytes = logged_write, logged_put
    try:
        m.run(OWNER, {RDI: OUT, RSI: STATE, RDX: BLOCK})
        result = "%#x" % int.from_bytes(mem.bytes_at(OUT, 2), "little")
    except FrontPassed:
        result = "front-passed"
    finally:
        mem.write, mem.put_bytes = plain_write, plain_put
    out = mem.bytes_at(OUT, RECORD)
    state_writes = ["%#x+%d" % (addr - HEAP_BASE, count) for addr, count in writes
                    if not STACK_LOW <= addr < STACK_TOP and not OUT <= addr < OUT + RECORD]
    return dict(result=result, out_written=spans([i for i, b in enumerate(out) if b != CANARY]),
                state_writes=";".join(state_writes) or "0", events=";".join(events) or "-")


def derive(image, patches=None):
    lines = ["\t".join(COLUMNS)]
    for name, overrides in SCENARIOS:
        case = dict(BASE, **overrides)
        try:
            case.update(run(image, case, patches or {}))
        except Halt as error:
            case.update(result="halt", out_written="-", state_writes="-", events=str(error).replace("\t", " "))
        lines.append("\t".join([name] + [str(case[column]) for column in COLUMNS[1:]]))
    return "\n".join(lines) + "\n"


WRITE_FREE_FIRST = ("cmp", "test", "calli", "jmpi", "pushm", "bt", "ucomisd")


def store_census(image):
    """Stores outside each callee's own frame; 0x35c1a40 may store through rax = its rdi."""
    found = {}
    for start in (SEARCH_ACTIVE, HISTORY, SEARCH_PROFILE, SEARCH_RUNTIME, HELPER):
        rows = list(decode_range(image, start, EXTENTS[start]))
        stores = [row for row in rows if row.a is not None and row.a[0] == "m"
                  and row.op not in WRITE_FREE_FIRST and row.a[1] != RSP]
        if start == HELPER:
            rax_writes = [row.va for row in rows
                          if (row.a == ("r", RAX) and row.op not in ("cmp", "test")) or row.op == "cdqe"]
            if rax_writes != [0x35C1A46]:
                raise Failure("0x35c1a40 rewrites rax at %s" % [hex(va) for va in rax_writes])
            stores = [row for row in stores if row.a[1] != RAX or row.a[2] is not None]
        found[start] = (len(rows), [hex(row.va) for row in stores])
    return found


def check_static(image):
    for start, end in EXTENTS.items():
        if image.exact_fde(start) != (start, end):
            raise Failure("FDE %#x does not end at %#x" % (start, end))
    rows = {row.va: row for row in decode_range(image, OWNER, OWNER_END)}
    for va, raw in WITNESS.items():
        if va not in rows or rows[va].data.hex() != raw:
            raise Failure("instruction bytes at %#x differ from %s" % (va, raw))
    for va, target in ((0x3C35121, SEARCH_ACTIVE), (0x3C35145, HISTORY), (0x3C35448, SEARCH_PROFILE),
                       (0x3C35587, SEARCH_RUNTIME)):
        if rows[va].op != "call" or rows[va].target != target:
            raise Failure("call %#x does not reach %#x" % (va, target))
    direct = {va: row.target for va, row in rows.items() if row.op == "call"}
    indirect = sorted(va for va, row in rows.items() if row.op in ("calli", "jmpi"))
    if direct != CALLS or indirect != list(INDIRECT):
        raise Failure("call census of 0x3c34fd0 changed")
    for va in INDIRECT:
        loads = [row for row in rows.values() if row.op == "mov" and row.a == rows[va].a and row.b[0] == "m"
                 and row.b[1] is None and row.b[4] == MEMCMP_SLOT]
        if not loads:
            raise Failure("%#x does not call through a register loaded from the memcmp slot" % va)
    if any(operand is not None and operand[0] == "i" and operand[1] & 0xFFFF == 0x10B
           for row in rows.values() for operand in (row.a, row.b)):
        raise Failure("0x3c34fd0 carries a 0x10b immediate")
    census = store_census(image)
    for start, (count, stores) in census.items():
        if stores:
            raise Failure("%#x stores outside its frame at %s" % (start, stores))
    return len(rows), census


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    count, census = check_static(image)
    text = derive(image)
    if "\thalt\t" in text:
        raise Failure("a baseline scenario halted")
    if any(line.split("\t")[COLUMNS.index("state_writes")] != "0" for line in text.splitlines()[1:]):
        raise Failure("a front check wrote outside the stack and the output")
    poked = run(image, dict(BASE), {}, poke=True)["state_writes"]
    if poked == "0":
        raise Failure("the write logger missed a state write")
    print("logger control: a search stub writing its ring length is logged as %s" % poked)
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise Failure("vectors.tsv differs from the derived table")
    for name, va, value in CONTROLS:
        mutated = derive(image, {va: value})
        changed = sum(1 for a, b in zip(text.splitlines(), mutated.splitlines()) if a != b)
        if not changed:
            raise Failure("control %s left the table unchanged" % name)
        print("control %-26s %#x -> %#04x: %d rows changed" % (name, va, value, changed))
    print("target %s" % SHA256)
    print("owner %#x..%#x %d instructions" % (OWNER, OWNER_END, count))
    for start, (rows, _) in census.items():
        print("store census %#x..%#x: %d instructions, no store outside the frame" % (start, EXTENTS[start], rows))
    print("scenarios %d, state writes 0, controls detected %d/%d" % (len(SCENARIOS), len(CONTROLS), len(CONTROLS)))
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
