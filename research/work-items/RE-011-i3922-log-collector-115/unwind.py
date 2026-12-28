"""Interpret the three cleanup regions of the log collector on synthetic live objects."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import x86_115 as x
import unwind_compare_115 as uw

ROOT = 0x16BFFA0
ROW = 0x16B9A80
ERROR = 0x16BA050
RELEASE = 0x635DE30
RESUME = 0x63F0A50
PANIC = 0x1680CAB
EXCEPTION = 0xABCDEF00
VTABLE = x.HEAP_BASE + 0x200
DROP = 0x70001300
DATA = x.HEAP_BASE + 0x800
TOPICS = x.HEAP_BASE + 0xA00
MESSAGE = x.HEAP_BASE + 0xC00
STACK = x.STACK_TOP - 0x2000
check = uw.require


class Exit(Exception):
    pass


def pad(frame, offset):
    row, = [s for s in frame["sites"] if s[0] <= offset < s[0] + s[1]]
    check(row[2] != 0, "call without a cleanup")
    return row[2], row[3]


def cleanup(m, pc, topic_slot, log_slot, error_slot, case, count, msg_cap, data_tag, length):
    if case == "clone":
        m.memory.write(STACK + topic_slot, 8, count)
        m.memory.write(STACK + topic_slot + 8, 8, TOPICS)
    elif case == "grow":
        row = STACK + log_slot
        for i, word in enumerate([count, TOPICS, count, VTABLE, DATA, length, 0xC0FFEE]):
            m.memory.write(row + 64 + 8*i, 8, word)
        m.memory.write(VTABLE + 32, 8, DROP)
    elif case == "box":
        row = STACK + error_slot
        for i, word in enumerate([data_tag, DATA, length, msg_cap, MESSAGE, 19 if msg_cap else 0]):
            m.memory.write(row + 8*i, 8, word)
    events = []

    def release(vm):
        events.append(("free", vm.regs[x.RDI], vm.regs[x.RSI], vm.regs[x.RDX]))

    def drop(vm):
        check(vm.regs[x.RDI] == STACK + log_slot + 112, "owner address")
        events.append(("drop", vm.regs[x.RSI], vm.regs[x.RDX], vm.memory.read(vm.regs[x.RDI], 8)))

    def resume(vm):
        events.append(("resume", vm.regs[x.RDI]))
        raise Exit

    def panic(vm):
        events.append(("panic",))
        raise Exit

    m.regs = [x.POISON]*16
    m.regs[x.RSP], m.regs[x.RAX] = STACK, EXCEPTION
    release_key, panic_key, resume_key = m.externals
    m.slots.update({release_key: release, DROP: drop, panic_key: panic})
    m.calls[resume_key] = resume
    try:
        for _ in range(70):
            ins = m.cache.get(pc)
            if ins is None:
                ins = x.decode(m.read_code, pc)
                m.cache[pc] = ins
            m.seen.add(pc)
            pc = m.step(ins)
    except Exit:
        return events
    raise ValueError("cleanup did not transfer control")


def cases():
    for n in (0, 1, 2, 4):
        release = [("free", TOPICS, n*32, 0)] if n else []
        yield ("clone", n, 0, 0, 0), release
        for length in (0, 3, 4096):
            yield ("grow", n, 0, 0, length), release + [("drop", DATA, length, 0xC0FFEE)]
    for cap in (1 << 63, 0, 19, 32):
        for tag in (0, 1, 2):
            for length in (0, 31):
                events = []
                if cap in (19, 32):
                    events.append(("free", MESSAGE, cap, 0))
                if tag == 1 and length:
                    events.append(("free", DATA, length, 0))
                yield ("box", 0, cap, tag, length), events
    yield ("double", 0, 0, 0, 0), []


def run(machine, pads, positions):
    traces = []
    for args, expected in cases():
        m = machine()
        name = args[0]
        observed = cleanup(m, pads[name], *positions, *args)
        expected = expected + ([("panic",)] if name == "double" else [("resume", EXCEPTION)])
        check(observed == expected, f"cleanup {args}: {observed}")
        traces.append(observed)
    return traces


def target(image, frame):
    def machine():
        m = x.Machine(image)
        m.real = {ROW, ERROR}
        m.externals = RELEASE, PANIC, RESUME
        for slot, dest in ((0x64DF4A0, RELEASE), (0x64DF4C0, PANIC)):
            check(image.relative().get(slot) == dest, "unexpected indirect target")
            m.memory.statics[slot] = dest
        return m

    pads = {}
    for key, call in (("clone", 0x16C02A3), ("grow", 0x16C03C1),
                      ("box", 0x16C052A), ("double", 0x16C054B)):
        offset, action = pad(frame, call - ROOT)
        check(action == int(key == "double"), "cleanup action")
        pads[key] = ROOT + offset
    return run(machine, pads, (8, 0x128, 0x68))


# An isolated virtual address space. The inputs are unlinked compiler objects.
# Resolve external symbols in the interpreter, without filling object fields.
MODEL, LOG_DROP, ERROR_DROP = 0x10000, 0x20000, 0x30000


def compiled(unit, switch=False):
    from objects import frame, parts

    fn = unit.entry()
    body, links = parts(fn)
    calls = {pos: symbol for pos, (kind, symbol, _) in links.items() if kind == 4}
    row, = [n for n in calls.values() if "drop_in_place" in n and "collector..Log$" in n]
    err, = [n for n in calls.values() if "drop_in_place" in n and "collector..SizeError$" in n]
    spans = [(MODEL, body, links), (LOG_DROP, *parts(unit.one(row))), (ERROR_DROP, *parts(unit.one(err)))]

    class Code:
        def offset(self, addr):
            raise x.EvidenceError(f"outside probe: {addr:#x}")

    def code(addr, n):
        for base, buf, _ in spans:
            if base <= addr < base + len(buf):
                return buf[addr-base:addr-base+n]
        raise x.Halt(f"outside probe code: {addr:#x}")

    def machine():
        m = x.Machine(Code())
        m.real = {LOG_DROP, ERROR_DROP}
        m.externals = 0x40000, 0x50000, 0x60000
        release_key, panic_key, resume_key = m.externals
        m.read_code = code
        for base, buf, fields in spans:
            for pos, (kind, sym, adj) in fields.items():
                if kind == 9 and (sym == "_rjem_sdallocx" or sym.endswith("panic_in_cleanup")):
                    check(adj == -4, "GOT addend")
                    m.memory.statics[base + pos + 4] = release_key if sym == "_rjem_sdallocx" else panic_key
                if kind == 4 and sym in (row, err, "_Unwind_Resume"):
                    check(adj == -4, "call addend")
                    site = base + pos - 1
                    op = x.decode(code, site)
                    check(op.op == "call" and op.target == site + 5, "call relocation")
                    op.target = {row: LOG_DROP, err: ERROR_DROP, "_Unwind_Resume": resume_key}[sym]
                    m.cache[site] = op
        return m

    pads = {}
    info = frame(fn)
    for key, call in (("clone", 0x2FB), ("grow", 0x41C), ("box", 0x596), ("double", 0x5B7)):
        offset, action = pad(info, call)
        check(action == int(key == "double"), "compiled cleanup action")
        pads[key] = MODEL + offset
    if switch:
        pads["clone"], pads["grow"] = pads["grow"], pads["clone"]
    return run(machine, pads, (0x10, 0x150, 0x118))
