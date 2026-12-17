#!/usr/bin/env python3
"""RE-005 #3917: executed-byte oracle for the node #115 finalized-withdrawal ledger event.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Three
instantiations of the VoteEthFinalizedWithdrawal action body are interpreted over one scenario grid:
0x2c02dd0 (dispatch arm 47), its twin 0x54f2b10 and the recording instantiation 0x54f2840. The Bridge2
state step behind slot 0x64e7a68 is a recording stub that returns a synthetic 112-byte result image. The
ledger sinks behind slots 0x64e6ad0 and 0x64ebc18 are recording stubs. A second pass runs the real error
drop 0x44e0810 and the real discard sink 0x3fbb2a0 and must leave the heap and the result identical, with
the users allocation as the only release. The Display arm 0x46ef710 is interpreted on every error value
handed to unwrap_failed. Byte patches of the interpreted code must each change the derived oracle.

Without --write the derived oracle must equal oracle.tsv and the record must equal records.json. The
Rust model is compared with oracle.tsv by src/bridge/tests/finalized_withdrawal_emulated.rs.

    python3 research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-emulation/verify.py [--write]
"""

import argparse
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, SHA256, STACK_TOP, STACK_SIZE, Halt, Machine, Panicked,
    decode_range, load_image,
)

ORACLE = HERE / "oracle.tsv"
RECORDS = HERE / "records.json"

LIMIT = 0x0CCCCCCCCCCCCCCC
OK_WORD = 0x1A2
CANARY = 0xA5

# Instantiations: entry, FDE end, Exchange offsets of the Bridge2 state, the history passed in R8, the
# clearinghouse vector (pointer, length = pointer + 8), the sink receiver and the sink slot.
VARIANTS = (
    ("0x2c02dd0", dict(entry=0x2C02DD0, end=0x2C03083, bridge=0xBA0, history=0x3F08, houses=0x7C8,
                       sink_self=0xB9B, sink_slot=0x64E6AD0)),
    ("0x54f2b10", dict(entry=0x54F2B10, end=0x54F2DC3, bridge=0xBA0, history=0x3F08, houses=0x7C8,
                       sink_self=0xB9B, sink_slot=0x64E6AD0)),
    ("0x54f2840", dict(entry=0x54F2840, end=0x54F2B09, bridge=0x1710, history=0x4A78, houses=0x1338,
                       sink_self=0x7C0, sink_slot=0x64EBC18)),
)

STEP_SLOT, ALLOC_SLOT, ALLOC_ERROR_SLOT = 0x64E7A68, 0x64DF480, 0x64DF490
DEALLOC_SLOT, MEMCPY_SLOT, UNWRAP_SLOT = 0x64DF4A0, 0x64DF508, 0x64DF6A0
DISCARD_SINK_SLOT, RECORDING_SINK_SLOT = 0x64E6AD0, 0x64EBC18
RELATIVE_SLOTS = {
    STEP_SLOT: 0x44D7B10, ALLOC_SLOT: 0x6355830, ALLOC_ERROR_SLOT: 0x141E251, DEALLOC_SLOT: 0x635DE30,
    UNWRAP_SLOT: 0x1680C30, DISCARD_SINK_SLOT: 0x3FBB2A0, RECORDING_SINK_SLOT: 0x51FB310,
}
MEMCPY_MARK = 0x7700000508          # GLOB_DAT memcpy@GLIBC_2.14 (symbol 7) has no file target
DROP, DISCARD_SINK, DISPLAY = 0x44E0810, 0x3FBB2A0, 0x46EF710
DROP_END, DISCARD_SINK_END, DISPLAY_END = 0x44E0B5A, 0x3FBB420, 0x46F312F
WRITE_STR_MARK = 0x7700001018
UNWRAP_VTABLE, UNWRAP_LOCATION, UNWRAP_MESSAGE = 0x648C5F8, 0x648B990, 0x7D3212

EX = HEAP_BASE + 0x10000
HOUSES = HEAP_BASE + 0x100000
HOUSE_STRIDE = 0x510
INPUT, SIGNER, OUT = HEAP_BASE + 0x2000, HEAP_BASE + 0x2100, HEAP_BASE + 0x3000
USERS = HEAP_BASE + 0x200000
FORMATTER, FORMATTER_VTABLE = HEAP_BASE + 0x4000, HEAP_BASE + 0x4100
DANGLING = 0x10                     # NonNull::dangling() of an empty 16-aligned vector

VALUE = bytes(range(0x10, 0x30))
USER = bytes(range(0x40, 0x54))
DESTINATION = bytes(range(0x60, 0x74))
SIGNER_BYTES = bytes(range(0x80, 0x94))
TIME = bytes(range(1, 13))
HASH = bytes(range(0xC0, 0xE0))
NONCE = 0x0102030405060708


def filler(count, seed):
    data = bytearray((seed + 7 * index) & 0xFF for index in range(count))
    return bytes(0x5A if byte == CANARY else byte for byte in data)


def image(word, flag):
    data = bytearray(filler(112, 0x31))
    data[0:2] = word.to_bytes(2, "little")
    data[2] = flag
    data[3:35] = HASH
    return bytes(data)


def payload(usd, nonce=NONCE):
    return VALUE + struct.pack("<QQ", nonce, usd) + USER + DESTINATION


# (name, usd, fees of perp DEX 0.., result word, decision flag, allocation succeeds)
SCENARIOS = (
    ("decide", 25_000_000, (1_000_000, 7_000_000), OK_WORD, 1, True),
    ("decide_one_house", 25_000_000, (3_000_000,), OK_WORD, 1, True),
    ("decide_usd_zero", 0, (0,), OK_WORD, 1, True),
    ("decide_round_5", 5, (5,), OK_WORD, 1, True),
    ("decide_below_limit", LIMIT - 1, ((1 << 64) - 1,), OK_WORD, 1, True),
    ("decide_fee_2p63p1", 1_000_000, ((1 << 63) + 1,), OK_WORD, 1, True),
    ("decide_fee_2p53p3", 1_000_000, ((1 << 53) + 3,), OK_WORD, 1, True),
    ("gate_at_limit", LIMIT, (1,), OK_WORD, 1, True),
    ("gate_above_limit", LIMIT + 1, (1,), OK_WORD, 1, True),
    ("gate_max", (1 << 64) - 1, (1,), OK_WORD, 1, True),
    ("gate_at_limit_no_house", LIMIT, (), OK_WORD, 1, True),
    ("flag_0", 10, (), OK_WORD, 0, True),
    ("flag_2", 10, (), OK_WORD, 2, True),
    ("flag_0x81", 10, (), OK_WORD, 0x81, True),
    ("flag_0xff", 10, (), OK_WORD, 0xFF, True),
    ("word_0x94", 10, (), 0x94, 1, True),
    ("word_0x9b", 10, (), 0x9B, 1, True),
    ("word_0x156", 10, (), 0x156, 1, True),
    ("word_0x1a3", 10, (), 0x1A3, 1, True),
    ("word_0x0a2", 10, (), 0x0A2, 1, True),
    ("word_0x2a2", 10, (), 0x2A2, 1, True),
    ("word_0xffff", 10, (), 0xFFFF, 1, True),
    # Error words with a flag other than 1: the word test (0x2c02e5c, jne 0x2c02fa9) runs before the flag
    # test (0x2c02e68), so these must still forward all 112 bytes (review finding on 88cc91ec3).
    ("word_0x94_flag_0", 10, (), 0x94, 0, True),
    ("word_0x156_flag_2", 10, (), 0x156, 2, True),
    ("word_0x1a3_flag_0", 10, (), 0x1A3, 0, True),
    ("word_0x94_flag_0_house", 10, (2_000_000,), 0x94, 0, True),
    ("no_house_decide", 10, (), OK_WORD, 1, True),
    ("alloc_failure", 10, (2_000_000,), OK_WORD, 1, False),
)
COLUMNS = ("fn", "scenario", "input", "fees", "time", "image", "step", "out", "sink", "panic", "events",
           "real_tail")

# (name, address, original byte, patched byte); every patch is applied to 0x2c02dd0 only.
CONTROLS = (
    ("gate_jae_to_ja", 0x2C02DF8, 0x83, 0x87),
    ("gate_jae_to_jge", 0x2C02DF8, 0x83, 0x8D),
    ("ok_word_0x1a3", 0x2C02E5E, 0xA2, 0xA3),
    ("word_compare_jne_to_je", 0x2C02E63, 0x85, 0x84),
    ("flag_compare_2", 0x2C02E69, 0x01, 0x02),
    ("houses_je_to_jne", 0x2C02E79, 0x84, 0x85),
    ("nonce_from_usd", 0x2C02E81, 0x20, 0x28),
    ("fee_from_0x4b8", 0x2C02EB5, 0xC0, 0xB8),
    ("users_from_destination", 0x2C02F37, 0x30, 0x44),
    ("hash_from_flag", 0x2C02E4C, 0x53, 0x52),
    ("delta_tag_low", 0x2C02F04, 0x80, 0x00),
    ("users_len_2", 0x2C02F4E, 0x01, 0x02),
    ("usd_divisor_next_constant", 0x2C02E8E, 0x0E, 0x16),
)


class Failure(Exception):
    pass


def spans(data, canary=CANARY):
    offsets = [index for index, byte in enumerate(data) if byte != canary]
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


def display(image_, word_bytes):
    """Interpret the Display arm 0x46ef710 on one error value and return the text it writes."""
    m = Machine(image_)
    m.memory.reset()
    m.memory.write(FORMATTER_VTABLE + 0x18, 8, WRITE_STR_MARK)
    m.memory.put_bytes(OUT, word_bytes)
    m.memory.write(FORMATTER, 8, 0x5150)
    m.memory.write(FORMATTER + 8, 8, FORMATTER_VTABLE)
    written = []

    def write_str(mm):
        if mm.regs[RDI] != 0x5150:
            raise Failure("write_str receiver %#x" % mm.regs[RDI])
        written.append(mm.memory.bytes_at(mm.regs[RSI], mm.regs[RDX]).decode())
        mm.regs[RAX] = 0

    m.slots = {WRITE_STR_MARK: write_str}
    m.run(DISPLAY, {RDI: OUT, RSI: FORMATTER})
    if len(written) != 1:
        raise Failure("Display wrote %d pieces" % len(written))
    return written[0]


def run(image_, relative, name, variant, case, patches, real_tail):
    m = Machine(image_, patches if name == "0x2c02dd0" else {})
    m.memory.reset()
    mem = m.memory
    for slot in RELATIVE_SLOTS:
        mem.statics[slot] = relative[slot]
    mem.statics[MEMCPY_SLOT] = MEMCPY_MARK
    usd, fees, word, flag, alloc_ok = case["usd"], case["fees"], case["word"], case["flag"], case["alloc_ok"]
    mem.put_bytes(EX + 0x60, TIME)
    houses = HOUSES if fees else DANGLING
    mem.write(EX + variant["houses"], 8, houses)
    mem.write(EX + variant["houses"] + 8, 8, len(fees))
    for index, fee in enumerate(fees):
        base = HOUSES + index * HOUSE_STRIDE
        mem.put_bytes(base, filler(HOUSE_STRIDE, 0x11 + index))
        mem.write(base + 0x4C0, 8, fee)
        mem.write(base + 0x4B8, 8, 0x0BADBADBADBADBAD + index)
    data = payload(usd)
    mem.put_bytes(INPUT, data)
    mem.put_bytes(SIGNER, SIGNER_BYTES)
    events, record = [], {}

    def step(mm):
        bad = [label for label, ok in (
            ("rsi", mm.regs[RSI] == EX + variant["bridge"]), ("rdx", mm.regs[RDX] == INPUT),
            ("rcx", mm.regs[RCX] == SIGNER), ("r8", mm.regs[R8] == EX + variant["history"]),
            ("r9", mem.bytes_at(mm.regs[R9], 12) == TIME),
            ("rdi", STACK_TOP - STACK_SIZE <= mm.regs[RDI] < STACK_TOP)) if not ok]
        events.append("step" + ("!" + "!".join(bad) if bad else ""))
        mem.put_bytes(mm.regs[RDI], image(word, flag))

    def drop(mm):
        events.append("drop:%#x" % mem.read(mm.regs[RDI], 2))

    def alloc(mm):
        events.append("alloc:%#x" % mm.regs[RDI])
        mm.regs[RAX] = USERS if alloc_ok else 0

    def alloc_error(mm):
        record["panic"] = "alloc_error|align=%d|size=%d" % (mm.regs[RDI], mm.regs[RSI])
        events.append("alloc_error")
        raise Panicked("alloc_error")

    def memcpy(mm):
        events.append("memcpy:%#x" % mm.regs[RDX])
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def dealloc(mm):
        target = "users" if mm.regs[RDI] == USERS else "%#x" % mm.regs[RDI]
        events.append("dealloc:%s:%#x:%d" % (target, mm.regs[RSI], mm.regs[RDX]))

    def sink(mm):
        cap, pointer, length = (mem.read(mm.regs[RSI] + 8 * index, 8) for index in range(3))
        self_ok = mm.regs[RDI] == EX + variant["sink_self"]
        events.append("sink" + ("" if self_ok else "!self"))
        record["sink"] = "users=%s;len=%d;cap=%d;time=%s;hash=%s;delta=%s" % (
            mem.bytes_at(pointer, 20 * length).hex(), length, cap, mem.bytes_at(mm.regs[RDX], 12).hex(),
            mem.bytes_at(mm.regs[RCX], 32).hex(), mem.bytes_at(mm.regs[R8], 32).hex())

    def unwrap(mm):
        events.append("unwrap")
        message = mem.bytes_at(mm.regs[RDI], mm.regs[RSI]).decode()
        value = mem.bytes_at(mm.regs[RDX], 2)
        path, line, column = image_.location(mm.regs[R8], relative)
        if mm.regs[RCX] != UNWRAP_VTABLE or mm.regs[R8] != UNWRAP_LOCATION or mm.regs[RDI] != UNWRAP_MESSAGE:
            raise Failure("unwrap arguments moved")
        record["panic"] = "unwrap|%s|%s|%#x|%s:%d:%d" % (
            message, display(image_, value), int.from_bytes(value, "little"), path, line, column)
        raise Panicked("unwrap")

    sink_target = relative[variant["sink_slot"]]
    m.calls = {} if real_tail else {DROP: drop}
    m.real = frozenset({DROP, DISCARD_SINK}) if real_tail else frozenset()
    m.slots = {relative[STEP_SLOT]: step, relative[ALLOC_SLOT]: alloc, relative[ALLOC_ERROR_SLOT]: alloc_error,
               MEMCPY_MARK: memcpy, relative[DEALLOC_SLOT]: dealloc, relative[UNWRAP_SLOT]: unwrap}
    if not (real_tail and sink_target == DISCARD_SINK):
        m.slots[sink_target] = sink
    out = "-"
    try:
        returned = m.run(variant["entry"], {RDI: OUT, RSI: EX, RDX: SIGNER, RCX: INPUT})
        if returned != OUT:
            raise Failure("%s %s returned %#x" % (name, case["scenario"], returned))
        out = mem.bytes_at(OUT, 112).hex()
    except Panicked:
        pass
    return dict(input=data.hex(), fees=",".join(str(fee) for fee in fees) or "-", time=TIME.hex(),
                image=image(word, flag).hex(), step="1" if any(e.startswith("step") for e in events) else "0",
                out=out, sink=record.get("sink", "-"), panic=record.get("panic", "-"), events=";".join(events) or "-",
                heap=bytes(mem.heap))


def derive(image_, relative, patches=None, real=True):
    rows = []
    for name, variant in VARIANTS:
        for scenario, usd, fees, word, flag, alloc_ok in SCENARIOS:
            case = dict(scenario=scenario, usd=usd, fees=fees, word=word, flag=flag, alloc_ok=alloc_ok)
            try:
                row = run(image_, relative, name, variant, case, patches or {}, False)
            except Halt as error:
                row = dict(input="-", fees="-", time="-", image="-", step="-", out="halt", sink="-",
                           panic="-", events=str(error), heap=b"")
            row.update(fn=name, scenario=scenario, real_tail="-")
            if real and row["out"] != "halt":
                tail = run(image_, relative, name, variant, case, patches or {}, True)
                same = (tail["out"], tail["panic"], tail["heap"]) == (row["out"], row["panic"], row["heap"])
                released = ",".join(e for e in tail["events"].split(";") if e.startswith("dealloc")) or "none"
                row["real_tail"] = ("same" if same else "differs") + ";" + released
            rows.append(row)
    lines = ["\t".join(COLUMNS)]
    for row in rows:
        lines.append("\t".join(row[column] for column in COLUMNS))
    return "\n".join(lines) + "\n", rows


def check_static(image_, relative):
    facts = {}
    for name, variant in VARIANTS:
        if image_.exact_fde(variant["entry"]) != (variant["entry"], variant["end"]):
            raise Failure("FDE of %s" % name)
        rows = decode_range(image_, variant["entry"], variant["end"])
        facts[name] = len(rows)
    for start, end in ((DROP, DROP_END), (DISCARD_SINK, DISCARD_SINK_END), (DISPLAY, DISPLAY_END)):
        if image_.exact_fde(start) != (start, end):
            raise Failure("FDE of %#x" % start)
    for slot, target in RELATIVE_SLOTS.items():
        if relative.get(slot) != target:
            raise Failure("slot %#x relocates to %s" % (slot, relative.get(slot)))
    memcpy = [(kind, addend, symbol) for slot, kind, addend, symbol in image_.relocations() if slot == MEMCPY_SLOT]
    if memcpy != [(6, 0, 7)]:
        raise Failure("memcpy slot relocation %s" % memcpy)
    vtable = [struct.unpack_from("<Q", image_.blob, image_.offset(UNWRAP_VTABLE + 8 * index))[0] for index in (1, 2)]
    if (relative.get(UNWRAP_VTABLE), vtable, relative.get(UNWRAP_VTABLE + 24)) != (DROP, [0x70, 0x10], 0x46EF6D0):
        raise Failure("unwrap vtable")
    for name, va, original, _ in CONTROLS:
        if image_.blob[image_.offset(va)] != original:
            raise Failure("control %s expects %#x at %#x" % (name, original, va))
    return facts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image_ = load_image()
    relative = image_.relative()
    counts = check_static(image_, relative)
    text, rows = derive(image_, relative)
    halted = [row["scenario"] for row in rows if row["out"] == "halt"]
    if halted:
        raise Failure("baseline halted: %s" % halted)
    differs = [(row["fn"], row["scenario"]) for row in rows if not row["real_tail"].startswith("same")]
    if differs:
        raise Failure("real drop/sink changed the result: %s" % differs)
    by_fn = {}
    for row in rows:
        by_fn.setdefault(row["fn"], []).append(tuple(row[c] for c in ("out", "sink", "panic", "step")))
    if not by_fn["0x2c02dd0"] == by_fn["0x54f2b10"] == by_fn["0x54f2840"]:
        raise Failure("the three instantiations disagree")
    # The word test precedes the flag test: every non-0x1a2 word is forwarded whole whatever byte 2 holds.
    order = [row for row in rows if int(row["image"][2:4] + row["image"][0:2], 16) != OK_WORD
             and row["image"][4:6] != "01"]
    if len(order) != 12 or any(row["out"] != row["image"] or row["sink"] != "-" for row in order):
        raise Failure("error words with flag != 1 are not forwarded whole")
    controls = []
    for name, va, original, patched in CONTROLS:
        mutated, _ = derive(image_, relative, {va: patched}, real=False)
        base = [line for line in text.splitlines() if line.startswith("0x2c02dd0\t")]
        changed = sum(1 for a, b in zip(base, (l for l in mutated.splitlines() if l.startswith("0x2c02dd0\t")))
                      if a.rsplit("\t", 1)[0] != b.rsplit("\t", 1)[0])
        if not changed:
            raise Failure("control %s left the oracle unchanged" % name)
        controls.append(dict(name=name, address="%#x" % va, original="%#04x" % original, patched="%#04x" % patched,
                             rows_changed=changed))
        print("control %-26s %#x %#04x -> %#04x: %d rows changed" % (name, va, original, patched, changed))
    record = dict(
        target=SHA256, instructions=counts, scenarios=len(SCENARIOS), rows=len(rows),
        decisions=sum(1 for row in rows if row["sink"] != "-"),
        error_words_with_other_flags_forwarded=len(order),
        panics=sorted({row["panic"] for row in rows if row["panic"] != "-"}),
        released=sorted({row["real_tail"] for row in rows}),
        events=sorted({row["events"] for row in rows if row["fn"] == "0x2c02dd0"}),
        controls=controls,
    )
    record_text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        ORACLE.write_text(text)
        RECORDS.write_text(record_text)
    else:
        if ORACLE.read_text() != text:
            raise Failure("oracle.tsv differs from the derived oracle")
        if RECORDS.read_text() != record_text:
            raise Failure("records.json differs from the derived record")
    print("target %s" % SHA256)
    print("instructions %s" % ", ".join("%s=%d" % item for item in counts.items()))
    print("rows %d (%d scenarios x %d instantiations), decisions recorded %d, controls detected %d/%d" % (
        len(rows), len(SCENARIOS), len(VARIANTS), record["decisions"], len(controls), len(CONTROLS)))
    print("0x2c02dd0 == 0x54f2b10 == 0x54f2840 on out, sink, panic and step")
    print("word test before flag test: %d error-word rows with byte 2 != 1 forward all 112 bytes" % len(order))
    print("oracle.tsv %s" % ("written" if args.write else "matches"))
    print("PASS")


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
