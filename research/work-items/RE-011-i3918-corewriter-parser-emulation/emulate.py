#!/usr/bin/env python3
"""RE-011 #3918: run the node #115 CoreWriter RawAction parser 0x38bf120 in the offline x86-64 interpreter.

The binary is never executed: tools/x86_115.py interprets its instruction bytes. The parser, the ABI `bytes`
decoder 0x392c7a0, the disabled-action BTreeSet search 0x35be2f0, every action decoder, the allocation wrapper
0x37be1f0 and the output Vec::push 0x3913e20 run as real code. Only the allocator, deallocator, memcpy/memset,
the Bytes drop functions and the three user-address checks at 0x38c01ea, 0x38c0205 and 0x38c023e are stubbed.

    python3 -B emulate.py            # print the outcome table and check it against the Rust model rules
    python3 -B emulate.py --write    # also write cases.tsv
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import RAX, RCX, RDI, RDX, RSI, R8, HEAP_BASE, Halt, Machine, load_image  # noqa: E402

PARSER = 0x38BF120
TOPIC0 = (0x456520, 0x453180)          # two 16-byte .rodata halves compared at 0x38bf20c / 0x38bf214
ADDRESS = (0x453800, 0x452100)         # 16 + 4 bytes compared at 0x38bf13b / 0x38bf143
JUMP_TABLE = 0x79E340
REJECT = {0x38C0323: "reject", 0x38C0332: "reject-length"}
CHECK_SLOT, CHECK_B, CHECK_C = 0x64E7A30, 0x46DC450, 0x3CB1C20
PUSH = 0x3913E20
REALLOC = 0x635A7A0                    # tikv-jemalloc-sys _rjem_realloc (registry node115-native-w3-tls-0318)
DETECT = 0x5CADD50                     # std_detect detect_and_initialize (registry node115-thinlto-5cadd50)
ELEMENT = 0x128

LOG, TOPICS, DATA, CTX, OUT, DISABLED, HASH, VEC, NODE = (HEAP_BASE + i * 0x1000 for i in range(9))
ARENA = HEAP_BASE + 0x20000
MARK = 0x7700000000
IMPORTS = {0x64DF508: "memcpy", 0x64DF750: "memset"}   # GLOB_DAT import slots (no file value)


class Run(Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.events = []
        self.next_alloc = ARENA
        relative = image.relative()
        text = image.named[".text"]
        self.real = frozenset(s for s in image.starts if text["address"] <= s < text["address"] + text["size"]) - {
            CHECK_B, CHECK_C, 0x38F74F0}
        self.memory.statics.update(relative)
        bss = image.named[".bss"]
        low, high = bss["address"], bss["address"] + bss["size"]
        plain = self.memory.bytes_at

        def bytes_at(addr, count):
            # .bss has no file bytes; a process starts with it zeroed (statics still win).
            if low <= addr < high and addr not in self.memory.statics:
                return bytes(count)
            return plain(addr, count)
        self.memory.bytes_at = bytes_at
        for i, slot in enumerate(IMPORTS):
            self.memory.statics[slot] = MARK + 0x10 * i
        self.step_limit = 2_000_000

    def bump(self, size, align=16):
        at = (self.next_alloc + align - 1) & ~(align - 1)
        self.next_alloc = at + max(size, 1)
        return at


def u64(v):
    return struct.pack("<Q", v)


def word(v):
    return v.to_bytes(32, "big")


def run_case(image, raw, *, topics_len=2, disabled=(), ctx58=0, address=None, topic0=None, user=b"\x77" * 20,
             data_override=None, patches=None):
    m = Run(image, patches)
    mem = m.memory
    mem.reset()
    ev = m.events
    imports = {MARK + 0x10 * i: name for i, name in enumerate(IMPORTS.values())}

    sizes = {}

    def alloc(mm):
        size = mm.regs[RDI]
        ev.append("alloc:%d" % size)
        mm.regs[RAX] = m.bump(size)
        sizes[mm.regs[RAX]] = size

    def realloc(mm):
        old, size = mm.regs[RDI], mm.regs[RSI]
        ev.append("realloc:%d" % size)
        new = m.bump(size)
        mem.copy(new, old, min(size, sizes.get(old, 0)))
        sizes[new] = size
        mm.regs[RAX] = new

    def detect(mm):
        # std_detect cache initializer: report no optional CPU feature (the portable code paths).
        mm.regs[RAX] = 0
        mm.regs[RDX] = 0
        mm.keep_rdx = True

    def dealloc(mm):
        ev.append("dealloc")

    def memcpy(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def memset(mm):
        mem.put_bytes(mm.regs[RDI], bytes([mm.regs[RSI] & 0xFF]) * mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def bytes_drop(mm):
        ev.append("data-drop")

    def check_a(mm):
        ev.append("check-a:" + mem.bytes_at(mm.regs[RSI], 20).hex())
        mm.regs[RAX] = 0

    def check_b(mm):
        ev.append("check-b")
        mm.regs[RAX] = 1

    def check_c(mm):
        ev.append("check-c")
        mm.regs[RAX] = 0

    def action_drop(mm):
        ev.append("action-drop")

    relative = image.relative()
    hooks = {relative[0x64DF480]: alloc, relative[0x64DF4A0]: dealloc, relative[CHECK_SLOT]: check_a}
    for vt in (0x64040E8, 0x64040C0, 0x6403FC0):
        hooks[relative[vt + 0x20]] = bytes_drop
    for mark, name in imports.items():
        hooks[mark] = {"memcpy": memcpy, "memset": memset}[name]
    m.slots = hooks
    m.calls = {CHECK_B: check_b, CHECK_C: check_c, 0x38F74F0: action_drop, REALLOC: realloc, DETECT: detect}
    hooks[DETECT] = detect
    hooks[REALLOC] = realloc
    m.real = m.real - set(hooks) - set(m.calls)

    t0 = topic0 if topic0 is not None else b"".join(image.blob[image.offset(a):image.offset(a) + 16] for a in TOPIC0)
    addr = address if address is not None else b"\x33" * 20
    data = data_override if data_override is not None else word(0x20) + word(len(raw)) + raw + bytes(-len(raw) % 32)
    mem.put_bytes(TOPICS, t0 + bytes(12) + user)
    mem.put_bytes(DATA, data)
    mem.put_bytes(LOG, u64(2) + u64(TOPICS) + u64(topics_len) + u64(0x6403FC0) + u64(DATA) + u64(len(data)) + u64(0)
                  + addr + bytes(4))
    ctx = bytearray(0x100)
    ctx[0x58] = ctx58
    for off, val in ((0x28, 0x1111), (0x38, 0x2222), (0x40, 0x3333)):
        ctx[off:off + 8] = u64(val)
    mem.put_bytes(CTX, bytes(ctx))
    mem.put_bytes(VEC, bytes(ELEMENT * 4))
    mem.put_bytes(OUT, bytes(0x18) + u64(4) + u64(VEC) + u64(0))
    if disabled:
        keys = sorted(disabled)
        node = bytearray(0xC8)
        for i, (ver, act) in enumerate(keys):
            node[16 * i] = ver
            node[16 * i + 8:16 * i + 16] = u64(act)
        node[0xBA:0xBC] = struct.pack("<H", len(keys))
        mem.put_bytes(NODE, bytes(node))
        mem.put_bytes(DISABLED, u64(NODE) + u64(0))
    else:
        mem.put_bytes(DISABLED, u64(0) + u64(0))
    mem.put_bytes(HASH, bytes(range(32)))
    path = []
    real_step = m.step

    trail = []

    calls = []

    def step(row):
        trail.append(row.va)
        del trail[:-6]
        if row.op in ("call", "calli", "jmpi"):
            calls.append("%x" % row.va)
            del calls[:-4]
        if row.va in REJECT or row.va == PUSH:
            path.append(row.va)
        return real_step(row)
    m.step = step
    try:
        m.run(PARSER, {RDI: LOG, RSI: CTX, RDX: OUT, RCX: DISABLED, R8: HASH})
    except (Halt, X.EvidenceError) as exc:
        return dict(outcome="halt", detail="%s after %s calls %s" % (exc, " ".join("%x" % t for t in trail), " ".join(calls)), events=ev, path=path)
    count = mem.read(OUT + 0x28, 8)
    element = mem.bytes_at(VEC, ELEMENT) if count else b""
    if count:
        outcome = "pushed"
    elif any(p in REJECT for p in path):
        outcome = REJECT[[p for p in path if p in REJECT][0]]
    else:
        outcome = "returned"
    return dict(outcome=outcome, count=count, element=element, events=ev, path=path, steps=m.steps)


# Mirror of src/evm/src/system.rs (parse_core_writer_frame, core_writer_action_words,
# split_core_writer_payload, decode_core_writer_action9). "A" address, "B" bool, int = unsigned byte width.
WORDS = {1: (4, "B", 8, 8, "B", 1, 16), 2: ("A", "B", 8), 3: ("A", 8, "B"), 4: (8,), 5: (8,), 6: ("A", 8, 8),
         7: (8, "B"), 8: (8, 1, 8), 10: (4, 8), 11: (4, 16), 12: (8, "A"), 13: ("A", "A", 4, 4, 8, 8),
         15: (1, 8, 8), 16: ("A", 1), 17: (1, 4, 4, 8)}


SCALED_MAX = 0x0CCCCCCCCCCCCCCB          # largest value below the `cmp ..., 0x0ccccccccccccccc; jae` bound


def padding(kind):
    return 12 if kind == "A" else 31 if kind == "B" else 32 - kind


def model(raw, disabled=()):
    """Accept or the first refusal of the Rust model, for the frame and the payload words."""
    if not raw or len(raw) > 1000:
        return "LengthOutOfRange"
    if len(raw) < 4:
        return "HeaderTooShort"
    version, action = raw[0], int.from_bytes(raw[1:4], "big")
    if (version, action) in disabled:
        return "ActionDisabled"
    if version != 1:
        return "UnsupportedVersion"
    if not (1 <= action <= 13 or 15 <= action <= 17):
        return "UnsupportedActionId"
    payload = raw[4:]
    if action == 9:
        if len(payload) < 96:
            return "Truncated"
        if any(payload[:12]):
            return "NonCanonicalAddress"
        if any(payload[32:63]) or payload[63] != 64:
            return "InvalidTailOffset"
        if any(payload[64:95]):
            return "StringTooLong"
        text = payload[96:96 + payload[95]]
        if len(text) < payload[95]:
            return "Truncated"
        try:
            text.decode("utf-8")
        except UnicodeDecodeError:
            return "InvalidUtf8"
        return "accept"
    words = WORDS[action]
    if len(payload) < 32 * len(words):
        return "Truncated"
    for i, kind in enumerate(words):
        if any(payload[32 * i:32 * i + padding(kind)]):
            return "NonCanonical"
    return "accept"


def payload_words(action, values):
    out = b""
    for kind, v in zip(WORDS[action], values):
        out += word(v) if kind != "A" else bytes(12) + v
    return out


def default_values(action):
    return [b"\x11" * 20 if k == "A" else 1 for k in WORDS[action]]


def frame(action, payload, version=1):
    return bytes([version]) + action.to_bytes(3, "big") + payload


def action9(text=b"abc", address=b"\x11" * 20, length=None, offset=64):
    n = len(text) if length is None else length
    return bytes(12) + address + word(offset) + word(n) + text + bytes(-len(text) % 32)


def cases():
    """(name, raw, keyword arguments, model disabled set)."""
    out = []
    for action in list(range(0, 19)) + [0x100, 0x10001, 0xFFFFFF]:
        payload = action9() if action == 9 else payload_words(action, default_values(action)) if action in WORDS \
            else bytes(32 * 4)
        out.append(("action-%d" % action, frame(action, payload), {}, ()))
        if action in WORDS:
            out.append(("action-%d-zero" % action, frame(action, bytes(32 * len(WORDS[action]))), {}, ()))
    for version in (0, 2, 0xFF):
        out.append(("version-%d" % version, frame(4, payload_words(4, [1]), version), {}, ()))
    for n in (0, 1, 2, 3):
        out.append(("raw-len-%d" % n, bytes([1, 0, 0, 4])[:n], {}, ()))
    out.append(("raw-len-4", frame(4, b""), {}, ()))
    out.append(("raw-len-1000", frame(4, payload_words(4, [1]) + bytes(1000 - 36)), {}, ()))
    out.append(("raw-len-1001", frame(4, payload_words(4, [1]) + bytes(1001 - 36)), {}, ()))
    for dis in ({(1, 4)}, {(1, 5)}, {(2, 4)}, {(0, 4), (1, 3), (1, 4), (1, 7)}, {(1, 14)}):
        name = "disabled-" + "-".join("%d.%d" % k for k in sorted(dis))
        out.append((name, frame(4, payload_words(4, [1])), {"disabled": dis}, dis))
    out.append(("disabled-v2-frame", frame(4, payload_words(4, [1]), 2), {"disabled": {(2, 4)}}, {(2, 4)}))
    for action, words in sorted(WORDS.items()):
        good = payload_words(action, default_values(action))
        out.append(("short-%d" % action, frame(action, good[:-1]), {}, ()))
        out.append(("trailing-%d" % action, frame(action, good + b"\xff" * 7), {}, ()))
        for i, kind in enumerate(words):
            bad = bytearray(good)
            bad[32 * i] = 1
            out.append(("pad-%d-w%d" % (action, i), frame(action, bytes(bad)), {}, ()))
            if kind == "B":
                for v in (2, 0xFF):
                    val = default_values(action)
                    val[i] = v
                    out.append(("bool-%d-w%d-%d" % (action, i, v), frame(action, payload_words(action, val)), {}, ()))
            elif kind != "A":
                for v in sorted({0, (1 << (8 * kind)) - 1, (1 << (8 * kind - 1)), 2, 3, 4}):
                    val = default_values(action)
                    val[i] = v
                    out.append(("val-%d-w%d-%x" % (action, i, v), frame(action, payload_words(action, val)), {}, ()))
    for name, p in (("a9-empty", action9(b"")), ("a9-255", action9(b"x" * 255)), ("a9-256", action9(b"x" * 256)),
                    ("a9-utf8", action9("hé".encode())), ("a9-badutf8", action9(b"\xff\xfe")),
                    ("a9-offset-32", action9(offset=32)), ("a9-short-text", action9(b"abc", length=5)[:96 + 3]),
                    ("a9-head-95", action9(b"")[:95]), ("a9-addr-pad", b"\x01" + action9()[1:])):
        out.append((name, frame(9, p), {}, ()))
    for action, index in ((1, 2), (1, 3), (10, 1)):
        for v in (SCALED_MAX - 1, SCALED_MAX, SCALED_MAX + 1, (1 << 63) - 1):
            val = default_values(action)
            val[index] = v
            out.append(("scaled-%d-w%d-%x" % (action, index, v), frame(action, payload_words(action, val)), {}, ()))
    for v in range(6):
        for action, index in ((1, 5), (8, 1), (15, 0), (16, 1)):
            val = default_values(action)
            val[index] = v
            out.append(("enum-%d-w%d-%d" % (action, index, v), frame(action, payload_words(action, val)), {}, ()))
    for kind in range(5):
        for first in (0, 1, 2):
            for second in (0, 1, 2):
                for amount in (0, 1, 100000, 1 << 63):
                    out.append(("a17-%d-%d-%d-%x" % (kind, first, second, amount),
                                frame(17, payload_words(17, [kind, first, second, amount])), {}, ()))
    good = frame(4, payload_words(4, [1]))
    out.append(("log-topics-1", good, {"topics_len": 1}, None))
    out.append(("log-topics-3", good, {"topics_len": 3}, None))
    out.append(("log-address", good, {"address": b"\x33" * 19 + b"\x34"}, None))
    out.append(("log-topic0", good, {"topic0": bytes(32)}, None))
    out.append(("data-not-abi-bytes", good, {"data_override": good}, None))
    out.append(("ctx58-1", good, {"ctx58": 1}, ()))
    return out


# Mutation controls: (name, patched byte address, byte, cases that must change outcome).
CONTROLS = (
    ("version-imm-2", 0x38BF50B, 0x02, ("action-4", "version-2")),
    ("action-bound-0f", 0x38BF518, 0x0F, ("a17-1-0-0-0", "a17-3-2-2-1")),
    ("scaled-bound-plus1", 0x38BFD4B, 0xCD, ("scaled-10-w1-ccccccccccccccc",)),
)


def outcome_rows(image, patches=None, only=None):
    rows = []
    for name, raw, kw, dis in cases():
        if only is not None and name not in only:
            continue
        r = run_case(image, raw, patches=patches, **kw)
        tag = "%02x" % r["element"][0] if r["outcome"] == "pushed" else "-"
        log = ",".join("%s=%s" % (k, "x" if k != "topics_len" else v) for k, v in sorted(kw.items()) if k != "disabled") or "-"
        disabled = ",".join("%d.%d" % k for k in sorted(kw.get("disabled", ()))) or "-"
        rows.append(dict(name=name, raw=raw.hex(), disabled=disabled, log=log, outcome=r["outcome"], tag=tag,
                         model=model(raw, dis) if dis is not None else "-", detail=r.get("detail") or ""))
    return rows


HEADER = ("name", "raw_hex", "disabled", "log", "outcome", "tag", "rust_frame_model")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    image = load_image()
    rows = outcome_rows(image)
    halts = [r for r in rows if r["outcome"] == "halt"]
    for r in halts:
        print("HALT", r["name"], r["detail"])
    text = "\t".join(HEADER) + "\n" + "".join(
        "\t".join(r[k] for k in ("name", "raw", "disabled", "log", "outcome", "tag", "model")) + "\n" for r in rows)
    target = HERE / "cases.tsv"
    if a.write:
        target.write_text(text)
    elif target.read_text() != text:
        raise SystemExit("FAIL: cases.tsv differs from a fresh emulation")
    structural = [r for r in rows if r["model"] != "-"]
    agree = sum((r["model"] == "accept") == (r["outcome"] == "pushed") for r in structural)
    rejected_by_values = sorted(r["name"] for r in structural if r["model"] == "accept" and r["outcome"] != "pushed")
    tags = sorted({(int(r["raw"][2:8], 16), r["tag"]) for r in rows if r["tag"] != "-"})
    print("cases %d, halts %d, pushed %d" % (len(rows), len(halts), sum(r["outcome"] == "pushed" for r in rows)))
    print("frame/word model agrees on %d of %d; %d model-accepted cases are refused after decoding"
          % (agree, len(structural), len(rejected_by_values)))
    print("action id -> first element byte:", " ".join("%d:%s" % t for t in tags))
    by_name = {r["name"]: r["outcome"] for r in rows}
    for name, at, value, expect in CONTROLS:
        changed = outcome_rows(image, {at: value}, set(expect))
        flipped = [r["name"] for r in changed if r["outcome"] != by_name[r["name"]]]
        print("control %s (%#x=%#04x): %d of %d outcomes changed" % (name, at, value, len(flipped), len(expect)))
        if sorted(flipped) != sorted(expect):
            raise SystemExit("FAIL: control %s not detected" % name)
    if halts:
        raise SystemExit("FAIL: %d halted cases" % len(halts))


if __name__ == "__main__":
    main()
