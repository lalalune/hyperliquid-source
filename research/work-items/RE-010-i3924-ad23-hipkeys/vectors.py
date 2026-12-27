"""RE-010 #3924. Synthetic selector differential with the offline #115 instruction model."""
from dataclasses import dataclass
import subprocess

import x86_115 as x
from unwind_compare_115 import require

# VAs measured in the #115 ELF. Table, lookups and calls are rechecked by verify.py.
@dataclass(frozen=True)
class Route:
    name: str
    start: int
    length: int
    table: int
    ctx: int
    cgu: int
    pair: int
    coin: int
    insert: int
    drop: int
    drop_set: int
    maps: tuple  # raw 6, 7, 8..10, 12, 13
    callers: tuple  # (FDE, direct call)

ROUTES = (
    Route("central", 0x2947ff0, 1801, 0x5fe5ac, 0x7c0, 6,
          0x22bbd20, 0x2c4faf0, 0x26d5bb0, 0x2931e00, 0x2474630,
          (0x2c66a20, 0x2c66fe0, 0x2c66730, 0x2c672c0, 0x2c66d00),
          ((0x2bdb5b0, 0x2bdb686), (0x2c1c680, 0x2c1c92f))),
    Route("recording", 0x52564e0, 1775, 0x91e328, 0x1330, 16,
          0x5348180, 0x55bd370, 0x51d26b0, 0x51c0fd0, 0x51b1980,
          (0x55e5b70, 0x55e6410, 0x55e6fa0, 0x55e6130, 0x55e7570),
          ((0x4e0fd10, 0x4e0fdee), (0x550b430, 0x550b9b5))),
    Route("timed", 0x5256bd0, 1775, 0x91e370, 0x7c0, 8,
          0x5348180, 0x55bd190, 0x51d26b0, 0x51c0fd0, 0x51b1980,
          (0x55e69d0, 0x55e7290, 0x55e6cb0, 0x55e5e50, 0x55e66f0),
          ((0x4e10080, 0x4e1015e), (0x551dcf0, 0x551e275))),
)
MAP_TAGS = (6, 7, 8, 12, 13)
NAMES = {0: 120, 1: 120, 2: 72, 4: 8, 5: 24, 11: 8, 14: 8, 16: 8, 17: 120}
COINS = {3: 8, 15: 32}
SLOTS = {
    0x64e6c48: 0x434fae0, 0x64e6a68: 0x446af70, 0x64df4a0: 0x635de30,
    0x64df6a0: 0x1680c30, 0x64df4c0: 0x1680cab,
}
# One row for Main, one named, one named with sentinel.
MIN = 1 << 63
ROWS = ((MIN, 0), (0, 0), (0, MIN + 1))
PAYLOAD = bytes(range(1, 97))


def cases():
    # tag, name length, helper failure (0 success, 1 unknown, 2 nontrivial payload),
    # row index or raw coin, optional metadata present, supplied bit, map allocation count
    for tag in range(18):
        if tag in NAMES:
            for n in (0, 100, 101):
                for val in (0, 1, 2, 3):
                    for bit in ((0, 1) if tag in (0, 1, 16) else (0,)):
                        yield tag, n, 0, val, 1, bit, 0
            for fail in (1, 2):
                for option, bit in (((0, 1), (1, 0), (1, 1)) if tag < 2 else ((0, 1),)):
                    yield tag, 100, fail, 0, option, bit, 0
        elif tag in COINS:
            for val in (0, 9999, 10000, 19999, 20000, 29999, 30000, (1 << 64) - 1):
                yield tag, 1, 0, val, 0, 0, 0
            for fail in (1, 2):
                yield tag, 1, fail, 0, 0, 0, 0
        else:
            for row in range(3):
                for count in (0, 2):
                    yield tag, 0, 0, row, 0, 0, count
            for fail in (1, 2):
                yield tag, 0, fail, 0, 0, 0, 0


def static_case(cpu, route, case):
    """Interpret the selector and the shared pair lookup, with explicit call contracts."""
    tag, n, fail, idx, present, bit, count = case
    out, action, state, rows, name, allocation = (
        x.HEAP_BASE + i for i in (0, 0x100, 0x300, 0x2000, 0x3400, 0x3600))
    v = state + route.ctx
    mem = cpu.memory
    mem.reset(0x3900)
    cpu.seen.clear()
    cpu.steps = 0
    cpu.unsupported_flags.clear()
    mem.statics = SLOTS.copy()
    write, read = mem.write, mem.read
    write(action, 1, tag)
    if tag < 2:
        write(action + 8, 8, 0 if present else MIN)
        write(action + 0x3d, 1, bit)
    if tag == 16:
        write(action + 0x6d, 1, bit)
    if tag in NAMES or tag in COINS:
        header = action + (NAMES | COINS)[tag]
        mem.put_bytes(name, b"x" * n)
        write(header, 8, n)
        write(header + 8, 8, name)
        write(header + 16, 8, n)
    write(v, 8, 3)
    write(v + 8, 8, rows)
    write(v + 16, 8, 3)
    for i, (marker, cls) in enumerate(ROWS):
        row = rows + 0x510*i
        write(row + 0x50, 8, i if i else idx)
        write(row + 0x378, 8, marker)
        write(row + 0x408, 8, cls)
    calls, keys, cleanup = [], [], []

    def unsupported(err):
        require(fail == 2 and read(err, 2) == 0 and mem.bytes_at(err + 16, 96) == PAYLOAD,
                "nontrivial error payload")

    def result(dst, call):
        calls.append(call)
        write(dst, 2, (0x1a2, 0x156, 0)[fail])
        if fail == 2:
            mem.put_bytes(dst + 16, PAYLOAD)
        return not fail

    def lookup(m):
        dst = m.regs[x.RDI]
        require((m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX]) == (v, name, n), "lookup ABI")
        if result(dst, "name"):
            write(dst + 8, 8, rows)

    def coin(m):
        dst = m.regs[x.RDI]
        require(m.regs[x.RSI] == state and m.regs[x.RDX] == header, "coin ABI")
        if result(dst, "coin"):
            write(dst + 8, 8, idx)

    def mapped(m, k):
        dst = m.regs[x.RDI]
        require(m.regs[x.RSI] == state and m.regs[x.RDX] == action + 8, "map ABI")
        if result(dst, "map" + str(k)):
            write(dst + 2, 1, 1 - bit)
            write(dst + 8, 8, count)
            write(dst + 16, 8, allocation if count else 8)
            write(dst + 24, 8, count)
            write(dst + 32, 8, rows + idx*0x510)

    def key(addr):
        require(read(addr, 8) == 6 and read(addr + 8, 1) in (0, 1), "explicit key")
        keys.append(str(read(addr + 8, 1)))

    def insert(m):
        arg = m.regs[x.RSI]
        key(arg)
        if route.name == "central":
            collection = read(arg + 16, 8)
            require(read(arg + 24, 8) == 0, "empty entry index")
        else:
            collection = m.regs[x.RDI]
        require(read(collection, 8) == 0 and read(collection + 16, 8) == 0, "empty set")
        write(collection + 16, 8, 1)

    def collect(m):
        begin = m.regs[x.RSI]
        require(m.regs[x.RDI] == out + 8 and read(begin, 8) == 0 and read(begin + 8, 8) == 2,
                "pair iterator ABI")
        key(begin + 16)
        key(begin + 32)
        # The measured boundary ends at the two input keys. Model BTreeSet uniqueness.
        write(out + 24, 8, len(set(keys)))

    def free(m):
        require(count != 0 and (m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]) ==
                (allocation, count*8, 0), "map free")
        cleanup.append("free")

    def drop_row(m):
        require(read(m.regs[x.RDI], 2) == 0x156, "eager row error")
        cleanup.append("row")

    def drop_error(m):
        if fail == 2:
            unsupported(m.regs[x.RDI])
        else:
            require(read(m.regs[x.RDI], 2) == 0x156, "discarded lookup error")
        cleanup.append("fallback")

    def panic(m):
        require((m.regs[x.RDI], m.regs[x.RSI], read(m.regs[x.RDX], 2), m.regs[x.RCX], m.regs[x.R8]) ==
                (0x7d3212, 43, 0x156, 0x648c5f8, 0x648b990), "row unwind ABI")
        raise x.Panicked()

    cpu.real = {0x434fae0}
    cpu.calls = {route.coin: coin, route.insert: insert, route.pair: collect,
                 0x44e0810: drop_row, route.drop: drop_error}
    for k, dest in zip(MAP_TAGS, route.maps, strict=True):
        cpu.calls[dest] = lambda m, k=k: mapped(m, k)
    cpu.slots = {0x446af70: lookup, 0x635de30: free, 0x1680c30: panic}
    try:
        require(cpu.run(route.start, {x.RDI: out, x.RSI: action, x.RDX: state}) == out, "return ABI")
    except x.Panicked:
        reply = "panic"
    else:
        status = read(out, 2)
        if status == 0x1a2:
            require(len(keys) == (2 if tag == 16 else 1), "key count")
            require(read(out + 24, 8) == len(set(keys)), "result set")
            reply = "".join(sorted(set(keys)))
        elif status == 0x156:
            reply = "err156"
        elif status == 0x158:
            require(read(out + 8, 8) == header, "invalid length reference")
            reply = "err158+" + str(header - action)
        else:
            unsupported(out)
            reply = "payload"
    if not reply[0].isdigit():
        require(not keys and not cleanup, "unexpected work after error")
    elif tag in NAMES or tag in COINS:
        require(cleanup == (["fallback"] if fail else ["row"]), "error cleanup")
    else:
        require(cleanup == (["free"] if count else []), "map cleanup")
    return ",".join(calls) + "|" + reply, "".join(keys), ",".join(cleanup), cpu.steps


def differential(image, executables):
    data = list(cases())
    require(len(set(data)) == len(data), "duplicate case")
    lines = [" ".join(map(str, c)) for c in data]
    result = ["selector\ttag length failure value present flag count\tcall|reply\tinput_keys\tcleanup\tsteps"]
    cpu = x.Machine(image)
    counts = {}
    for route in ROUTES:
        seen = set()
        answers = subprocess.run([str(executables[route.name])], text=True, check=True,
                                 input="\n".join(lines)+"\n", capture_output=True).stdout.splitlines()
        for case, line, answer in zip(data, lines, answers, strict=True):
            simulated = static_case(cpu, route, case)
            require(simulated[0] == answer, f"{route.name} {line}: Python {simulated}, Rust {answer}")
            result.append("\t".join(map(str, (route.name, line, *simulated))))
            seen.update(cpu.seen)
        counts[route.name] = {"cases": len(data),
                              "selector_instructions": sum(route.start <= va < route.start + route.length
                                                           for va in seen),
                              "pair_helper_instructions": sum(0x434fae0 <= va < 0x434fc29 for va in seen)}
    return ("\n".join(result)+"\n").encode(), counts
