"""#115 canonical named checkpoints. Static x86 interpretation only."""

import csv
import hashlib
import importlib.util
from pathlib import Path
import struct
import argparse
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GROUPS = (
    "typed",
    "perp",
    "spot",
    "bridge",
    "stake",
    "hyper",
    "vote",
    "timers",
    "clearing",
    "spot-clearing",
    "fees",
    "accounts",
    "controls",
)


def folder(g):
    return PACKETS / ("RE-009-node115-abci-" + g + "-checkpoint")


def module(g):
    spec = importlib.util.spec_from_file_location("integrated_" + g, folder(g) / "verify.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


v = module("typed")
X, require = v.X, v.require
hyper, fees, timers = map(module, ("hyper", "fees", "timers"))
H = bytes.fromhex
RAW = X.HEAP_BASE + 0x300000
TOP = X.STACK_TOP - 0x100
DE, OUT = TOP + 0x20, TOP + 0x68
PREFIX = b"\x81\xa8exchange\xde\x00\x3b"


def fields(name):
    values = {}
    for g in GROUPS:
        with (folder(g) / "replay.tsv").open() as f:
            for row in csv.reader(f, delimiter="\t", strict=True):
                if row[0] != name:
                    continue
                k = row[1], int(row[2])
                require(
                    k not in values
                    and row[3] == (v.EXCHANGE if k[0] == "exchange" else v.LOCUS)[k[1]]["key"],
                    "field key",
                )
                values[k] = H(row[-2])
    require(len(values) == 74, "all fields")
    return values


def assemble(values):
    frame = bytearray(PREFIX + v.s("locus") + H("de0011"))
    for r in v.RECORDS:
        k = r["scope"], r["index"]
        frame.extend(v.s(r["key"]))
        frame.extend(H("90") if r["key"] == "aux" else values[k])
    return bytes(frame)


def setup(im):
    # Combine the TLS locations and instruction semantics checked by the
    # individual field replays. Retain one heap and TLS seed for the file.
    v.trackers._psllq(im)
    groups = tuple(v.THREAD_OPS) + (
        (0x470414F, 0x470415B, 0x4704160),
        (0x470A6E2, 0x470A6EE, 0x470A6F4),
        timers.THREAD,
    )
    for field, attr in [
        ("perp", "FS_OPS"),
        ("spot", "FS"),
        ("spot-clearing", "THREAD_OPS"),
        ("clearing", "THREAD"),
        ("controls", "FS_OPS"),
    ]:
        groups += tuple(getattr(module(field), attr))
    with patch.object(v, "THREAD_OPS", groups):
        v.thread_state(im)
    for pack, build in [(fees, fees.machine), (timers, timers.make_reader)]:
        build(im)
        v.emulate.base.PC_HOOKS.update(pack.v.emulate.base.PC_HOOKS)
    reader = v.maps.Reader(im)
    return reader


def read(reader, frame):
    # Enter the file reader at the join after a successful buffer read.
    # 0x422e674 sets up the deserializer itself, including its depth budget.
    # No inferred map length, field offsets or map-end checks are supplied.
    require(len(frame) < 0x100000, "input bound")
    b = v.emulate.base

    class Machine(reader._machine):
        def step(self, row):
            if row.op == "bsr" or row.op in hyper.BYTE_SHUFFLES:
                return hyper.h.HashMachine.step_ext(self, row)
            return super().step(row)

    m = Machine(reader.im)
    m.real = set()
    mem = m.memory
    mem.reset()
    for slot, name in reader.syms.items():
        if name in b.LIBC:
            target = 0x7600002000 + 16 * list(b.LIBC).index(name)
            mem.statics[slot] = target
            m.slots[target] = b.LIBC[name]
    mem.put_bytes(RAW, frame)
    mem.write(TOP + 0x30, 8, len(frame))
    m.regs = [X.POISON] * 16
    for reg in X.CALLEE_SAVED:
        m.regs[reg] = 0x1111111111111100 + reg
    m.regs[X.R15] = RAW
    m.regs[X.RSP] = TOP
    pc = 0x422E674
    m.steps = 0
    m.dispatch = []
    m.transfers = []
    try:
        while pc not in (0x422E6BB, 0x422E6C8):
            m.steps += 1
            if m.steps > 10000000:
                raise X.Halt("instruction limit")
            m.seen.add(pc)
            if pc in b.PC_HOOKS:
                pc = b.PC_HOOKS[pc](m, None)
                continue
            row = m.cache.get(pc)
            if row is None:
                raw = m.read_code(pc, 4)
                if raw[:3] in (H("f30f5a"), H("f20f2a")) and raw[3] >= 0xC0:
                    dst, src = raw[3] >> 3 & 7, raw[3] & 7
                    if raw[0] == 0xF3:
                        m.set_low(dst, b.f32_to_f64_bits(m.xmm[src] & 0xFFFFFFFF))
                    else:
                        x = m.regs[src] & 0xFFFFFFFF
                        m.set_low(dst, X.to_bits(float(x - (1 << 32) if x >> 31 else x)))
                    pc += 4
                    continue
                row = hyper.decode_extra(m.read_code, pc)
                m.cache[pc] = row
            if row.op in ("call", "calli", "jmpi"):
                target = row.target if row.op == "call" else m.get(row.a, 8)
                if row.op != "call" and not target and row.a[0] == "m":
                    slot = m.address(row.a)
                    target = reader.rel.get(slot, 0)
                    if target:
                        mem.statics[slot] = target
                if target not in m.calls and not callable(m.slots.get(target)):
                    m.real.add(target)
                m.transfers.append((pc, target))
            old = pc
            pc = m.step(row)
            if old == b.DISPATCH:
                m.dispatch.append(pc)
    except Exception:
        print("fault", hex(pc), m.steps, "remaining", mem.read(DE + 0x18, 8), "arms", len(m.dispatch))
        print("tail", [(hex(a), hex(b)) for a, b in m.transfers[-6:]])
        raise
    m.error = mem.read(OUT, 1)
    m.exchange = m.regs[X.RBX] if pc == 0x422E6BB else None
    m.left = mem.read(DE + 0x18, 8)
    require(m.regs[X.RSP] == TOP and mem.read(DE + 0x10, 8) + m.left == RAW + len(frame), "return balance")
    if m.exchange is not None:
        require(
            {
                0x422E6AA,
                0x3266520,
                0x32CAF70,
                0x32CB0DC,
                0x2FD7260,
                0x332C430,
                0x2FDA834,
                0x2FE4615,
                0x2FE4F0E,
                0x422E6AF,
            }
            <= m.seen,
            "file reader path",
        )
        require(
            m.error == 9 and mem.read(OUT + 8, 8) == m.exchange and m.heap.size[m.exchange] == 0x27A8,
            "success object",
        )

    return m


OFFSETS = (0xF8, 0xA00, 0x1308)
BASE = X.HEAP_BASE


def records():
    rows = []
    for i in range(3):
        payload = bytes((n * 17 + i * 83 + 13) % 256 for n in range(2048))
        rows.append(payload + struct.pack("<QQ", 5 + i, 0x102030405060708 + i))
    return b"".join(rows)


def restore(image, decoded, external, fill=0xA5):
    # Preserve every object and reader allocation as-is. The modeled
    # database calls pass only the three decoded cache rows to the loader.
    require(decoded.exchange is not None and decoded.left == 0, "incomplete checkpoint")
    data = decoded.memory.bytes_at(decoded.exchange + 0x1108, 0xBB8)
    # Supply only decoded sidecar records. File access, table handles and
    # path formatting are isolated stubs. #115 assembles the live value.
    require(len(data) == 0xBB8 and len(external) == 0x1830, "restore input size")
    source, dest, selected, home, hub = (BASE + i for i in (0x1000, 0x4000, 0x9000, 0x9100, 0x9200))
    calls = []

    class RestoreMachine(X.Machine):
        def step(self, row):
            if row.va == 0x38C2690:
                require(
                    self.regs[X.RSI] == hub and self.regs[X.RDX] == selected and self.regs[X.RCX] == 0,
                    "loader",
                )
                calls.append("load")
            return super().step(row)

    m = RestoreMachine(image)
    mem = m.memory
    mem.reset()
    mem.statics.update(image.relative())
    mem.statics[0x64F01D8] = 0  # logging disabled
    mem.put_bytes(source, decoded.memory.bytes_at(decoded.exchange, 0x27A8))
    require(decoded.heap.next - BASE < 0x170000, "reader heap bounds")
    mem.heap[0x10000:0x170000] = decoded.memory.heap[0x10000:0x170000]
    mem.put_bytes(selected, struct.pack("<QQQQ", 0, 1, 0, 77))
    mem.put_bytes(home, bytes(48))

    def prepare(cpu):
        require(cpu.regs[X.RSI] == home, "prepare")
        calls.append("prepare")
        cpu.regs[X.RAX] = cpu.regs[X.RDI]
        mem.copy(cpu.regs[X.RDI], home, 48)

    def dispatch(cpu):
        require(cpu.regs[X.RSI] == selected and cpu.regs[X.RCX] == 1, "dispatch")
        calls.append("dispatch")
        cpu.regs[X.RAX] = cpu.regs[X.RDI]
        mem.copy(cpu.regs[X.RDI], cpu.regs[X.RDX], 48)

    def open_hub(cpu):
        require(cpu.regs[X.RSI] == 0, "hub")
        calls.append("hub")
        cpu.regs[X.RAX] = hub

    def format_path(cpu):
        require(cpu.regs[X.RSI] == 0x44F3C9, "path template")
        cpu.regs[X.RAX] = cpu.regs[X.RDI]
        mem.put_bytes(cpu.regs[X.RDI], struct.pack("<QQQ", 0, 1, 0))

    def read_sidecar(cpu):
        require(cpu.regs[X.RCX] == 0x646E818, "read location")
        calls.append("read")
        cpu.regs[X.RAX] = cpu.regs[X.RDI]
        mem.put_bytes(cpu.regs[X.RDI], bytes(8) + external)

    def descriptor(cpu):
        kind = cpu.regs[X.RSI]
        require(kind in (26, 27, 28) and cpu.regs[X.RDX] == hub + 16, "table descriptor")
        calls.append(kind)
        cpu.regs[X.RAX] = cpu.regs[X.RDI]
        mem.put_bytes(cpu.regs[X.RDI], bytes([fill]) * 0xF8)

    def save_sidecar(cpu):
        require(cpu.regs[X.RCX] == 0x646E800, "write location")
        calls.append("write")
        require(mem.bytes_at(cpu.regs[X.RDI], 0x1830) == external, "sidecar order")
        cpu.regs[X.RAX] = 0

    def memcpy(cpu):
        cpu.regs[X.RAX] = cpu.regs[X.RDI]
        mem.copy(cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX])

    mem.statics[0x64DF508] = 0x7200000000
    m.real = {0x434B9F0, 0x38C2690, 0x3C27F30, 0x3C284F0, 0x3C28210, 0x38C2580}
    m.calls.update(
        {
            0x38B3830: prepare,
            0x44681E0: dispatch,
            0x38B3AD0: open_hub,
            0x422E730: read_sidecar,
            0x422F030: save_sidecar,
            0x3D4CBE0: descriptor,
            0x3D4C7C0: descriptor,
            0x3D4D000: descriptor,
        }
    )
    m.slots.update({mem.statics[0x64DF6E8]: format_path, 0x7200000000: memcpy})
    ret = m.run(0x3C2E860, {X.RDI: dest, X.RSI: source, X.RDX: selected, X.RCX: home})
    require(ret == dest and {0x3C2F2D4, 0x434BCF3, 0x38C2977, *m.real} <= m.seen, "restore return")
    require(calls == ["prepare", "dispatch", "hub", "load", "read", 26, 27, 28, "write"], "restore order")
    live = mem.bytes_at(dest + 0x1108, 0x26D8)
    require(b"".join(live[p : p + 0x810] for p in OFFSETS) == external, "cache rows")
    for _, src, _, dst, width in hyper.LAYOUT:
        require(live[dst : dst + width] == data[src : src + width], f"restored field {src:#x}")
    return mem.bytes_at(dest, 0x42C8), m


def write(reader, compact, restored, layout, expected):
    live = compact if layout == "compact" else compact[:0x7C0] + bytes([0xA5]) * 0xB70 + compact[0x7C0:]
    entry = {"compact": 0x5480950, "expanded": 0x5481900}[layout]
    calls = {int(r[layout]["value_call"][0], 16): r for r in v.RECORDS}
    post = {pc + 5 for pc in calls}
    require(len(calls) == 75, "writer call sites")
    trace = []

    class Writer(fees.Writer):
        def step(self, row):
            if row.va in calls:
                f = calls[row.va]
                key = f["scope"], f["index"]
                require(row.op == "call", "field call")
                trace.append([key, row.va, row.target])
            if row.va in post:
                require(self.memory.read(self.regs[X.RSP], 8) == 0x8000000000000004, "field write")
                trace[-1].append(self.memory.read(v.VEC + 16, 8))
            if row.op in ("call", "calli", "jmpi"):
                target = row.target if row.op == "call" else self.get(row.a, 8)
                if target not in self.calls and target not in self.slots:
                    self.real.add(target)
            if row.op in hyper.BYTE_SHUFFLES:
                return hyper.h.HashMachine.step_ext(self, row)
            return super().step(row)

    w = Writer(reader.im)
    w.step_limit = 8000000
    w.real = set()
    mem = w.memory
    mem.reset()
    mem.heap[0x10000:0x170000] = restored.memory.heap[0x10000:0x170000]
    mem.statics.update(reader.rel)
    for slot, name in reader.syms.items():
        if name in v.emulate.base.LIBC:
            target = 0x7600002000 + 16 * list(v.emulate.base.LIBC).index(name)
            mem.statics[slot] = target
            w.slots[target] = v.emulate.base.LIBC[name]
    w.heap = v.emulate.Heap()
    w.heap.next = BASE + 0x170000
    for table in (w.slots, w.calls):
        table.update(
            {v.emulate.ALLOC: w.heap.alloc, v.emulate.REALLOC: w.heap.realloc, v.emulate.FREE: w.heap.free}
        )
    mem.put_bytes(v.BASE, live)
    mem.put_bytes(v.SER, struct.pack("<Q", v.VEC) + H("0004000100"))
    mem.put_bytes(v.VEC, struct.pack("<QQQ", 0x100000, v.OUT, 0))
    mem.write(v.SER + 16, 8, v.BASE)
    with patch.object(X, "decode", hyper.decode_extra):
        ret = w.run(entry, {X.RDI: v.SER + 32, X.RSI: v.SER + 16, X.RDX: v.SER})
    require(ret == v.SER + 32 and mem.read(ret, 8) == 0x8000000000000004, "writer result")
    result = mem.bytes_at(v.OUT, mem.read(v.VEC + 16, 8))
    require([r[0] for r in trace] == [(f["scope"], f["index"]) for f in v.RECORDS], "writer order")
    require(w.heap.next <= v.BASE, "writer allocation bounds")
    if result != expected:
        delta = next(
            (i for i, (a, b) in enumerate(zip(result, expected)) if a != b), min(len(result), len(expected))
        )
        print(
            "delta",
            delta,
            next((r for r in trace if len(r) > 3 and r[3] > delta), None),
            result[delta : delta + 24].hex(),
            expected[delta : delta + 24].hex(),
        )
    require(result == expected, "complete writer bytes")
    return result, trace, w


def checkpoint(im, name):
    with patch.object(X, "STACK_SIZE", 0x80000):
        frame = assemble(fields(name))
        decoded = read(setup(im), frame)
        require(len(decoded.dispatch) == len(set(decoded.dispatch)) == 59, "exchange arms")
        compact, _ = restore(im, decoded, records())
        return frame, compact, decoded


def sha(data):
    return hashlib.sha256(data).hexdigest()


def reached(im, machine):
    # Boundary table starts actually entered, and the address membership
    # of individual instructions, are deliberately counted separately.
    addresses = sorted(machine.seen)
    entered = sorted(set(im.starts).intersection(addresses))
    ranges = []
    for va in entered:
        start, end = im.exact_fde(va)
        off = im.offset(start)
        ranges.append(f"{start:x}-{end:x} {sha(im.blob[off : off + end - start])}")
    return (
        len(addresses),
        sha(b"".join(struct.pack("<Q", va) for va in addresses)),
        len(ranges),
        sha(("\n".join(ranges) + "\n").encode()),
    )


def controls(reader, frame):
    failed = [
        ("empty", b"", 0, 0),
        ("nil", b"\xc0", 6, 0),
        ("nil-exchange", b"\x81\xa8exchange\xc0", 6, 0),
        ("short-name", frame[:4], 1, 2),
        ("short-context", frame[:25] + b"\xc1", 0, 0),
        ("truncated-last", frame[:-1], 1, 0),
        ("trailing-byte", frame + b"\x00", 9, 1),
    ]
    for name, data, tag, left in failed:
        m = read(reader, data)
        require((m.error, m.left, m.exchange is not None) == (tag, left, tag == 9), name)
        try:
            restore(reader.im, m, records())
        except X.EvidenceError as exc:
            require(str(exc) == "incomplete checkpoint", "control failure")
        else:
            raise X.EvidenceError("unexpected complete frame")
        yield name, len(data), sha(data), m.error, m.left, len(m.dispatch)


def tsv(header, rows):
    return (
        "\n".join(["\t".join(header.split()), *["\t".join(map(str, row)) for row in rows]]) + "\n"
    ).encode()


def derive(im):
    reader = setup(im)
    calls, steps, inputs = [], [], []
    result = {}
    cache = records()
    for name in ("populated", "alternate"):
        values = fields(name)
        frame = assemble(values)
        m = read(reader, frame)
        require(
            m.error == 9 and m.left == 0 and len(m.dispatch) == len(set(m.dispatch)) == 59,
            "exchange dispatch",
        )
        compact, restored = restore(im, m, cache)
        require(len(compact) == 0x42C8 and m.heap.next < BASE + 0x170000, "live layout")
        result[name + ".rmp"] = frame
        inputs.append(
            (
                name,
                len(frame),
                sha(frame),
                m.error,
                m.left,
                len(m.dispatch),
                m.heap.next - BASE - 0x10000,
                sha(m.memory.bytes_at(m.exchange, 0x27A8)),
                sha(cache),
                sha(compact),
            )
        )
        stages = {"reader": m, "restore": restored}
        traces = []
        for layout in ("compact", "expanded"):
            out, trace, w = write(reader, compact, restored, layout, frame)
            require(sha(out) == sha(frame), "named writer")
            stages[layout] = w
            traces.append(trace)
        for (key, a, ta, end_a), (key2, b, tb, end_b), f in zip(*traces, v.RECORDS, strict=True):
            require(
                key == key2 and ta == tb and end_a == end_b and end_a <= len(frame), "paired field writer"
            )
            raw = H("90") if f["key"] == "aux" else values[key]
            begin = end_a - len(raw)
            k = v.s(f["key"])
            require(frame[begin - len(k) : begin] == k and frame[begin:end_a] == raw, "isolated field bytes")
            if f["key"] != "aux":
                base = v.offset(im, f, "compact")
                require(
                    v.offset(im, f, "expanded") == base + (0xB70 if base >= 0x7C0 else 0), "expanded address"
                )
            calls.append((name, *key, f["key"], hex(a), hex(b), hex(ta), begin, end_a, sha(raw)))
        for stage, machine in stages.items():
            steps.append((name, stage, machine.steps, *reached(im, machine)))
        print(
            name,
            len(frame),
            "bytes",
            sha(frame),
            "59 dispatches, 75 field calls in each writer, no differences",
        )
    result["frames.tsv"] = tsv(
        "fixture bytes sha256 success_tag unread arms arena_bytes exchange_sha256 cache_sha256 compact_sha256",
        inputs,
    )
    result["fields.tsv"] = tsv(
        "fixture scope index key compact_call expanded_call target begin end value_sha256", calls
    )
    result["execution.tsv"] = tsv(
        "fixture stage steps distinct_pcs sorted_pc_sha256 entered_fde_starts extent_digest", steps
    )
    result["controls.tsv"] = tsv("case bytes input_sha256 tag unread arms", controls(reader, frame))
    print("6 native refusals and 1 unread-tail control reproduced")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="write regenerated files to a separate directory")
    args = parser.parse_args()
    im = X.load_image(expected=SHA)
    print("Linux x86-64 node #115", SHA)
    with patch.object(X, "STACK_SIZE", 0x80000):
        results = derive(im)
    for name, data in results.items():
        if args.out:
            require(args.out.resolve() != HERE, "separate output directory")
            args.out.mkdir(parents=True, exist_ok=True)
            (args.out / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)
        print(sha(data), name)


if __name__ == "__main__":
    main()
