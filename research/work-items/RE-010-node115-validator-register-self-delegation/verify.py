#!/usr/bin/env python3
"""RE-010 #3919: node #115 CValidatorAction::Register through the post-registration self-delegation call.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never
executed. This re-derives every claim of README.md:

* the exact FDE extents of the owner 0x2c77640 and of the wrapper 0x2c6bad0, the five R_X86_64_RELATIVE slots the
  register arm and the wrapper call through, and the raw bytes of every instruction a corruption control patches;
* the decision table in vectors.tsv: the owner is interpreted from its real entry over a scenario grid whose
  external calls are recording stubs (the staking bodies are not interpreted); the wrapper 0x2c6bad0 is interpreted
  for real, both inside the owner and alone;
* corruption controls: each patched instruction must change the derived table.

Without --write the derived table must equal vectors.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-validator-register-self-delegation/verify.py [--write]
"""

import argparse
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, RSP, SHA256, Halt, Machine, decode_range, load_image,
)

VECTORS = HERE / "vectors.tsv"

OWNER, OWNER_END = 0x2C77640, 0x2C77BA5      # l1/src/exchange/impl_user.rs:195:40 owner (CValidatorAction)
WRAP, WRAP_END = 0x2C6BAD0, 0x2C6BBED        # self-delegation wrapper called at 0x2c77af7
DROP, CLONE = 0x2C94F00, 0x2CD8480           # 112-byte error-record drop, action clone
BALANCE, REGISTER, DELEGATE = 0x3C3B8E0, 0x3C3D480, 0x3C34FD0
SLOTS = {0x64E7F08: BALANCE, 0x64E7F10: REGISTER, 0x64E7E70: DELEGATE,
         0x64E7F00: 0x3C377B0, 0x64E4F48: 0x3C3F5A0}   # last two belong to the non-register arm
CALL_SITES = {0x2C779C1: 0x64E7F08, 0x2C77A3C: 0x64E7F10, 0x2C6BB75: 0x64E7E70}
DIRECT_SITES = {0x2C77996: DROP, 0x2C77A08: CLONE, 0x2C77AF7: WRAP, 0x2C77B7E: DROP, 0x2C6BB0A: DROP}
DISCARD_RETURN = 0x2C77B83       # return address of the owner's drop of a failed wrapper's record

# Raw instruction bytes the controls patch (VA -> bytes); each must be a decoded instruction boundary.
WITNESS = {
    0x2C776A6: "0f841a010000",          # je 0x2c777c6                 +0x10e4 == 0 takes the allowlist lookup
    0x2C77A42: "66817c2450a201",        # cmpw $0x1a2, 0x50(%rsp)      register result
    0x2C77A4E: "746f",                  # je 0x2c77abf                 register arm continues to self-delegation
    0x2C77ADE: "0f846cffffff",          # je 0x2c77a50                 zero initial_wei skips the wrapper
    0x2C77AF7: "e8d43fffff",            # callq 0x2c6bad0
    0x2C77B06: "0f8444ffffff",          # je 0x2c77a50                 wrapper success
    0x2C77B7E: "e87dd30100",            # callq 0x2c94f00              failure record dropped
    0x2C77B83: "e9c8feffff",            # jmp 0x2c77a50                ... then success written anyway
    0x2C77A50: "6641c70424a201",        # movw $0x1a2, (%r12)
    0x2C6BAE3: "8b8680000000",          # movl 0x80(%rsi), %eax        native-token tag, 32 bits
    0x2C6BAF0: "83f801",                # cmpl $0x1, %eax
    0x2C6BB5C: "48c7042402000000",      # movq $0x2, (%rsp)            delegation mode
    0x2C6BB64: "48c744240800000000",    # movq $0x0, 0x8(%rsp)         flag word
    0x2C6BB75: "ff15f5c28703",          # callq *0x64e7e70
}
CONTROLS = (
    ("allowlist_route_inverted", 0x2C776A7, 0x85),       # je 0x2c777c6 -> jne (+0x10e4 route selection)
    ("register_arm_skips_wrapper", 0x2C77A4E, 0x75),     # je -> jne
    ("zero_wei_reaches_wrapper", 0x2C77ADF, 0x85),       # je -> jne (second opcode byte)
    ("failure_not_swallowed", 0x2C77B07, 0x85),          # je -> jne
    ("delegation_mode_1", 0x2C6BB60, 0x01),              # mode immediate 2 -> 1
    ("native_gate_zero", 0x2C6BAF2, 0x00),               # cmpl $1 -> cmpl $0
    ("lockup_flag_set", 0x2C6BB6C, 0x01),                # flag immediate 0 -> 1
)

EX = HEAP_BASE + 0x1000          # Exchange (fields at +0x60/+0x68/+0x80/+0xb9a/+0xd88/+0x1090/+0x10e4)
DESC = HEAP_BASE + 0x4000        # CValidatorAction (word0 niche, +0x50 flag, +0x58 initial_wei)
USER = HEAP_BASE + 0x5000
USER2 = HEAP_BASE + 0x5100
OUT = HEAP_BASE + 0x6000
STAKING = EX + 0xD88
CANARY = 0xA5
RECORD = 0x70
USER_BYTES = bytes(range(0x31, 0x45))
USER2_BYTES = bytes(range(0x61, 0x75))
TIME = (0x00004D2C).to_bytes(4, "little") + (0x00005265).to_bytes(4, "little") + (0x1DCD6500).to_bytes(4, "little")

MEMCMP_SLOT, MEMCMP_STUB = 0x64DFB50, 0x7700000100   # GLOB_DAT memcmp@GLIBC_2.2.5; stub address is synthetic
TREE = HEAP_BASE + 0x8000        # allowlist B-tree nodes (Exchange +0x1060 root, +0x1068 height)
LOW, HIGH = bytes([0x10]) * 20, bytes([0x70]) * 20

BASE = dict(route="owner", chain=3, min_self=10_000, native=1, wei=100_000, disable=0, balance=100_000,
            register=0x1A2, delegate=0x1A2, allowlist="open")
# Allowlist shapes: "open" sets Exchange+0x10e4 (no lookup); the others clear it and build the +0x1060 tree.
TREES = {
    "null": None,
    "leaf_hit": [(LOW, USER_BYTES, HIGH)],
    "leaf_miss": [(LOW, HIGH)],
    "deep_hit": [(LOW,), (bytes([0x05]) * 20,), (USER_BYTES, HIGH)],    # root key, left leaf, right leaf
    "deep_miss": [(HIGH,), (LOW,), (bytes([0x7F]) * 20,)],
}
SCENARIOS = (
    ("ok_self_delegate", {}),
    ("allowlist_null_root", dict(allowlist="null")),
    ("allowlist_leaf_hit", dict(allowlist="leaf_hit")),
    ("allowlist_leaf_miss", dict(allowlist="leaf_miss")),
    ("allowlist_deep_hit", dict(allowlist="deep_hit")),
    ("allowlist_deep_miss", dict(allowlist="deep_miss")),
    ("ok_zero_wei_zero_min", dict(wei=0, min_self=0)),
    ("zero_wei_below_min", dict(wei=0)),
    ("chain_local", dict(chain=0)),
    ("chain_sandbox", dict(chain=1)),
    ("wei_bound", dict(wei=0x0CCCCCCCCCCCCCCC)),
    ("wei_max", dict(wei=0x0CCCCCCCCCCCCCCB, min_self=0, balance=0x0CCCCCCCCCCCCCCB)),
    ("delegations_disabled", dict(disable=1)),
    ("disabled_zero_wei_zero_min", dict(disable=1, wei=0, min_self=0)),
    ("native_missing", dict(native=0)),
    ("native_missing_zero_wei_zero_min", dict(native=0, wei=0, min_self=0)),
    ("below_min_self", dict(wei=9_999)),
    ("balance_short", dict(balance=99_999)),
    ("balance_surplus", dict(balance=100_001)),
    ("register_err_96", dict(register=0x96)),
    ("register_err_97", dict(register=0x97)),
    ("register_err_135", dict(register=0x135)),
    ("register_err_zero_wei", dict(register=0x97, wei=0, min_self=0)),
    ("delegate_err_95", dict(delegate=0x95)),
    ("delegate_err_9b", dict(delegate=0x9B)),
    ("delegate_err_10c", dict(delegate=0x10C)),
    ("delegate_err_10b", dict(delegate=0x10B)),
    # Two failing conditions per row, one row per pair of adjacent front-end checks, so that the table fixes their
    # order: a model that runs any pair the other way round returns the later check's tag on that pair's row.
    ("allowlist_miss_chain_local", dict(allowlist="leaf_miss", chain=0)),
    ("chain_local_wei_bound", dict(chain=0, wei=0x0CCCCCCCCCCCCCCC)),
    ("wei_bound_disabled", dict(wei=0x0CCCCCCCCCCCCCCC, disable=1)),
    ("disabled_native_missing", dict(disable=1, native=0)),
    ("native_missing_below_min", dict(native=0, wei=9_999)),
    ("below_min_balance_short", dict(wei=9_999, balance=9_998)),
    # Native-token tags wider than the low byte the owner tests at 0x2c77978; the wrapper compares all 32 bits.
    ("owner_native_0x100", dict(native=0x100)),
    ("owner_native_2", dict(native=2)),
    ("owner_native_0x101", dict(native=0x101)),
    ("wrap_native_0", dict(route="wrapper", native=0)),
    ("wrap_native_1", dict(route="wrapper")),
    ("wrap_native_1_err_9b", dict(route="wrapper", delegate=0x9B)),
    ("wrap_native_2", dict(route="wrapper", native=2)),
    ("wrap_native_0x101", dict(route="wrapper", native=0x101)),
)
COLUMNS = ("scenario", "route", "allowlist", "chain", "min_self", "native", "wei", "disable", "balance", "register",
           "delegate", "wrapper", "out_tag", "out_written", "out_word8", "out_record", "events")


class Failure(Exception):
    pass


def record_for(tag):
    """A recognisable 112-byte error record whose first word is the tag and which never repeats the canary."""
    body = ((tag * 7 + index) & 0xFF for index in range(2, RECORD))
    return tag.to_bytes(2, "little") + bytes(0x5A if byte == CANARY else byte for byte in body)


def who(data):
    return {USER_BYTES: "user", USER2_BYTES: "user2"}.get(bytes(data), "other")


class Harness:
    def __init__(self, image, patches=None):
        self.image = image
        self.patches = patches or {}
        relative = image.relative()
        for slot, target in SLOTS.items():
            if relative.get(slot) != target:
                raise Failure("slot %#x relocates to %s, expected %#x" % (slot, relative.get(slot), target))
        self.statics = {slot: relative[slot] for slot in SLOTS}

    def run(self, case):
        m = Machine(self.image, self.patches)
        m.memory.reset()
        m.memory.statics.update(self.statics)
        mem = m.memory
        events = []
        state = {"clone": None, "delegate_record": None, "register_record": None}

        mem.put_bytes(EX + 0x10E4, b"\x01" if case["allowlist"] == "open" else b"\x00")
        root, height = build_tree(mem, case["allowlist"])
        mem.write(EX + 0x1060, 8, root)
        mem.write(EX + 0x1068, 8, height)
        mem.put_bytes(EX + 0xB9A, bytes([case["chain"]]))
        mem.write(EX + 0x1090, 8, case["min_self"])
        mem.write(EX + 0x80, 4, case["native"])
        mem.put_bytes(EX + 0x60, TIME)
        mem.write(DESC, 8, 0x20)                                 # nonnegative word0: register arm
        mem.put_bytes(DESC + 0x50, bytes([case["disable"]]))
        mem.write(DESC + 0x58, 8, case["wei"])
        mem.put_bytes(USER, USER_BYTES)
        mem.put_bytes(USER2, USER2_BYTES)

        def balance(mm):
            ok = mm.regs[RDI] == STAKING and mem.bytes_at(mm.regs[RSI], 20) == USER_BYTES
            events.append("balance" if ok else "balance!args")
            mm.regs[RAX] = case["balance"]

        def clone(mm):
            if mm.regs[RSI] != DESC:
                events.append("clone!args")
            state["clone"] = mm.regs[RDI]
            mem.put_bytes(mm.regs[RDI], bytes([0xC1]) * 0x68)
            mm.regs[RAX] = mm.regs[RDI]

        def register(mm):
            bad = []
            if mm.regs[RSI] != STAKING:
                bad.append("staking")
            if mm.regs[RDX] & 0xFF != case["chain"]:
                bad.append("chain")
            if mem.bytes_at(mm.regs[RCX], 12) != TIME:
                bad.append("time")
            if mem.bytes_at(mm.regs[R8], 20) != USER_BYTES:
                bad.append("user")
            if mm.regs[R9] != state["clone"]:
                bad.append("clone")
            events.append("register" + ("!" + ",".join(bad) if bad else ""))
            if case["register"] == 0x1A2:
                mem.write(mm.regs[RDI], 2, 0x1A2)
            else:
                state["register_record"] = record_for(case["register"])
                mem.put_bytes(mm.regs[RDI], state["register_record"])

        def delegate(mm):
            if mm.regs[RSI] != STAKING:
                events.append("delegate!staking")
            block = mem.bytes_at(mm.regs[RDX], 0x4D)
            mode = int.from_bytes(block[0:8], "little")
            flag = int.from_bytes(block[8:16], "little")
            amount = int.from_bytes(block[16:24], "little")
            time_ok = "ok" if block[0x18:0x24] == TIME else "bad"
            events.append("delegate:%d:%d:%d:%s:%s:%d:%s" % (
                mode, flag, amount, who(block[0x24:0x38]), who(block[0x38:0x4C]), block[0x4C], time_ok))
            if case["delegate"] == 0x1A2:
                mem.write(mm.regs[RDI], 2, 0x1A2)
            else:
                state["delegate_record"] = record_for(case["delegate"])
                mem.put_bytes(mm.regs[RDI], state["delegate_record"])

        def memcmp(mm):
            count = mm.regs[RDX]
            left, right = mem.bytes_at(mm.regs[RDI], count), mem.bytes_at(mm.regs[RSI], count)
            events.append("cmp" if count == 20 and left == USER_BYTES else "cmp!args")
            mm.regs[RAX] = 0 if left == right else 1 if left > right else 0xFFFFFFFF

        def drop(mm):
            data = mem.bytes_at(mm.regs[RDI], RECORD)
            tag = int.from_bytes(data[:2], "little")
            from_delegate = state["delegate_record"] is not None and data == state["delegate_record"]
            if from_delegate:
                events.append("discard:%#x:delegate" % tag)
            elif mem.read(mm.regs[RSP], 8) == DISCARD_RETURN:
                # The wrapper's own refusal (it wrote only the tag), dropped by the owner at 0x2c77b7e.
                events.append("discard:%#x:wrapper" % tag)
            elif tag == 0x10A:
                events.append("drop10a")
            else:
                events.append("drop:%#x:?" % tag)

        m.calls = {DROP: drop, CLONE: clone}
        m.slots = {BALANCE: balance, REGISTER: register, DELEGATE: delegate, MEMCMP_STUB: memcmp}
        m.memory.statics[MEMCMP_SLOT] = MEMCMP_STUB
        if case["route"] == "owner":
            m.real = frozenset({WRAP})
            result = m.run(OWNER, {RDI: OUT, RSI: EX, RDX: USER, RCX: DESC})
            entered = WRAP in m.seen
        else:
            result = m.run(WRAP, {RDI: OUT, RSI: EX, RDX: USER, RCX: USER2, R8: case["wei"]})
            entered = True
        if case["route"] == "owner" and result != OUT:      # the wrapper returns through memory only
            raise Failure("%s: returned %#x" % (case["scenario"], result))
        out = mem.bytes_at(OUT, RECORD)
        written = [index for index, byte in enumerate(out) if byte != CANARY]
        record = "-"
        if state["register_record"] is not None and out == state["register_record"]:
            record = "register"
        elif state["delegate_record"] is not None and out == state["delegate_record"]:
            record = "delegate"
        word8 = "-"
        if 8 in written:
            word8 = "%#x" % int.from_bytes(out[8:16], "little")
        collapsed = []
        for event in events:
            if collapsed and event == "cmp" and collapsed[-1].startswith("cmp*"):
                collapsed[-1] = "cmp*%d" % (int(collapsed[-1][4:]) + 1)
            else:
                collapsed.append("cmp*1" if event == "cmp" else event)
        events = collapsed
        return {
            "wrapper": "yes" if entered else "no",
            "out_tag": "%#x" % int.from_bytes(out[:2], "little"),
            "out_written": spans(written),
            "out_word8": word8,
            "out_record": record,
            "events": ";".join(events) or "-",
        }


def build_tree(mem, shape):
    """BTreeSet<[u8; 20]> nodes: keys at +8 (stride 20), u16 length at +0xe6, child edges at +0xe8."""
    nodes = TREES.get(shape)
    if not nodes:
        return 0, 0
    addresses = [TREE + 0x200 * index for index in range(len(nodes))]
    for address, keys in zip(addresses, nodes):
        mem.write(address, 8, 0)
        for index, key in enumerate(keys):
            mem.put_bytes(address + 8 + 20 * index, key)
        mem.write(address + 0xE6, 2, len(keys))
    if len(nodes) == 1:
        return addresses[0], 0
    mem.write(addresses[0] + 0xE8, 8, addresses[1])
    mem.write(addresses[0] + 0xF0, 8, addresses[2])
    return addresses[0], 1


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


def derive(image, patches=None):
    harness = Harness(image, patches)
    rows = []
    for name, overrides in SCENARIOS:
        case = dict(BASE, **overrides, scenario=name)
        try:
            observed = harness.run(case)
        except Halt as error:
            observed = {"wrapper": "-", "out_tag": "halt", "out_written": "-", "out_word8": "-",
                        "out_record": "-", "events": str(error).replace("\t", " ")}
        row = dict(case, **observed)
        rows.append(row)
    return rows


def render(rows):
    lines = ["\t".join(COLUMNS)]
    for row in rows:
        values = []
        for column in COLUMNS:
            value = row[column]
            if column in ("register", "delegate", "native") and isinstance(value, int):
                value = "%#x" % value
            values.append(str(value))
        lines.append("\t".join(values))
    return "\n".join(lines) + "\n"


def check_static(image):
    for start, end in ((OWNER, OWNER_END), (WRAP, WRAP_END)):
        if image.exact_fde(start) != (start, end):
            raise Failure("FDE %#x does not end at %#x" % (start, end))
    rows = {row.va: row for start, end in ((OWNER, OWNER_END), (WRAP, WRAP_END))
            for row in decode_range(image, start, end)}
    for va, raw in WITNESS.items():
        if va not in rows or rows[va].data.hex() != raw:
            raise Failure("instruction bytes at %#x differ from %s" % (va, raw))
    for va, slot in CALL_SITES.items():
        row = rows[va]
        if row.op != "calli" or row.next + int.from_bytes(row.data[2:6], "little", signed=True) != slot:
            raise Failure("call site %#x does not read slot %#x" % (va, slot))
    for va, target in DIRECT_SITES.items():
        if rows[va].op != "call" or rows[va].target != target:
            raise Failure("direct call %#x does not reach %#x" % (va, target))
    calls = sorted(va for va, row in rows.items() if row.op in ("call", "calli") and OWNER <= va < OWNER_END)
    expected = [0x2C7770D, 0x2C77793, 0x2C77831, 0x2C77996, 0x2C779C1, 0x2C77A08, 0x2C77A3C, 0x2C77AF7, 0x2C77B7E]
    if calls != expected:
        raise Failure("owner call census changed: %s" % [hex(va) for va in calls])
    wrap_calls = sorted(va for va, row in rows.items() if row.op in ("call", "calli") and WRAP <= va < WRAP_END)
    if wrap_calls != [0x2C6BB0A, 0x2C6BB75]:
        raise Failure("wrapper call census changed: %s" % [hex(va) for va in wrap_calls])
    return len([va for va in rows if OWNER <= va < OWNER_END]), len([va for va in rows if WRAP <= va < WRAP_END])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    owner_count, wrap_count = check_static(image)
    rows = derive(image)
    text = render(rows)
    if any(row["out_tag"] == "halt" for row in rows):
        raise Failure("baseline scenario halted: %s" % [row["scenario"] for row in rows if row["out_tag"] == "halt"])
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise Failure("vectors.tsv differs from the derived table")
    detected = 0
    for name, va, value in CONTROLS:
        mutated = render(derive(image, {va: value}))
        if mutated == text:
            raise Failure("control %s at %#x left the table unchanged" % (name, va))
        changed = sum(1 for a, b in zip(text.splitlines(), mutated.splitlines()) if a != b)
        print("control %-28s %#x -> %#04x: %d rows changed" % (name, va, value, changed))
        detected += 1
    print("target %s" % SHA256)
    print("owner %#x..%#x %d instructions, wrapper %#x..%#x %d instructions" % (
        OWNER, OWNER_END, owner_count, WRAP, WRAP_END, wrap_count))
    print("scenarios %d, controls detected %d/%d" % (len(rows), detected, len(CONTROLS)))
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
