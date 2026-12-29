# SPDX-License-Identifier: MIT
"""RE-012 #3927. Compare the synchronous reply and its six direct boundaries."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
from tempfile import TemporaryDirectory

import capstone


MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
W = runpy.run_path(str(HERE.parent / "RE-012-i3927-thread-closure-tables/witness.py"))
C = runpy.run_path(str(HERE / "compiler.py"))
import unwind_compare_115 as U
from unwind_compare_115 import require
import x86_115 as X

ENTRY, MODEL = 0x5a5dbc0, 0x8000000
DIRECT = {"8snapshot17": 0x4fac310, "8contains17": 0x4fac7e0,
          "5reset17": 0x5617370, "6charge17": 0x59db3a0,
          "5range17": 0x4dce320, "7collect17": 0x5acca00,
          "_Unwind_Resume": 0x63f0a50}
SLOTS = {"unlock_slow": (0x64e0f38, 0x5bb5650), "9lock_slow": (0x64e01f8, 0x5bb59d0),
         "now": (0x64e0990, 0x1629690), "panic_in_cleanup": (0x64df4c0, 0x1680cab)}
DATA = {0x938671: b"reset_counters", 0x453530: struct.pack("<dd", 0.01, 0.05)}


def decode(start, body):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    refs, lengths = [], {}
    for op in cs.disasm(body, start):
        lengths[op.address] = op.size
        if op.mnemonic == "call" and op.operands[0].type == capstone.CS_OP_IMM:
            refs.append([op.address-start+op.imm_offset, 4, op.operands[0].imm])
        elif "rip" in op.op_str:
            kind = {"lea": 2, "movaps": 2, "call": 9}[op.mnemonic]
            refs.append([op.address-start+op.disp_offset, kind, op.address+op.size+op.disp])
    require(sum(lengths.values()) == len(body), "incomplete function")
    return refs, lengths


def compare(image, obj):
    call = 0x5a61539
    opcode, disp = struct.unpack("<2si", image.body(call, 6))
    slot = call+6+disp
    require(image.fdes[0x5a60a50]["end"] > call+6 and opcode == b"\xff\x15"
            and slot == 0x64ebfb0 and image.slots[slot] == hex(ENTRY), "reply caller")
    # The only direct destination without an FDE is a PLT entry.
    resume = DIRECT["_Unwind_Resume"]
    pos = image._offset(".plt", resume)
    opcode, delta = struct.unpack_from("<2si", image.data, pos)
    plt = image.secs[".rela.plt"]
    rows = image.data[plt["offset"]:plt["offset"]+plt["size"]]
    info, = [i for addr, i, add in struct.iter_unpack("<QQq", rows)
             if addr == resume+6+delta and add == 0]
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    require(opcode == b"\xff\x25" and info & 0xffffffff == 7 and
            symbols[info >> 32][0] == "_Unwind_Resume", "exception resumption import")
    for dest in DIRECT.values():
        require(dest in image.fdes or dest == 0x63f0a50, "helper FDE")
    for slot, dest in SLOTS.values():
        require(image.slots[slot] == hex(dest) and dest in image.fdes, "GOT")
    for addr, data in DATA.items():
        offset = image._offset(".rodata", addr)
        require(image.data[offset:offset+len(data)] == data, "target reset data")
    length = image.fdes[ENTRY]["end"]-ENTRY
    target = image.body(ENTRY, length)
    require(length == 1729 and sha256(target).hexdigest() ==
            "5d9b8d4faa0106747b55edfc16afc1e706f6f7a0aeb979b95803bab4e6523320", "reply body")
    f, = [f for f in obj.functions() if "7Context5reply17" in f[0][0]]
    info = W["function"](obj, f)
    raw = bytes.fromhex(info["body"])
    body = bytearray(raw)
    refs = []
    for row in info["fields"]:
        name, kind, at = (row[k] for k in ("symbol", "kind", "offset"))
        require(row["addend"] == -4 and body[at:at+4] == bytes(4), "compiler field")
        if kind == 4:
            addr, = [addr for key, addr in DIRECT.items() if key in name]
        elif kind == 9:
            addr, = [a for key, (a, _) in SLOTS.items() if key in name]
        else:
            require(kind == 2, "data relocation")
            _, sym, _ = obj.relocations(f[1])[at+f[2]]
            _, _, idx, off, _ = obj.syms[sym]
            addr, = [a for a, data in DATA.items() if obj.section(idx)[off:].startswith(data)]
        refs.append([at, kind, addr])
        struct.pack_into("<i", body, at, addr-(MODEL+at+4))
    fields, lengths = decode(ENTRY, target)
    bound, model_lengths = decode(MODEL, bytes(body))
    require(len(fields) == 19 and refs == bound and
            Counter((k, a) for _, k, a in fields) == Counter((k, a) for _, k, a in refs), "bindings")
    frames = [dict(W["unwind"](frame), sites=[list(row) for row in frame["sites"]])
              for frame in (image.frame(ENTRY), obj.frame(f[1], f[2]))]
    return dict(target=target.hex(), compiler=info, target_fields=fields, model_fields=refs,
                raw_equal=sum(a == b for a, b in zip(raw, target)), frames=frames,
                instructions=[len(lengths), len(model_lengths)]), bytes(body)


CTX, REQ, OUT, COUNT, CACHE, ROWS, BLOCK = (X.HEAP_BASE + n*0x400 for n in range(7))
TREE = 1 << 63
ITERATOR = bytes(range(56))
VECTOR = (4, X.HEAP_BASE+0x9000, 2)
PEERS = (4, X.HEAP_BASE+0xa000, 0, 2)
LOCKS = {COUNT+16: "counter", CACHE+16: "cache"}


def words(*items):
    return struct.pack("<%dQ" % len(items), *items)


def populate(mem, shape, parent, lower, upper):
    # Only first and last paths are materialized. Poison fills every omitted node.
    tag = TREE+1
    mem.write(BLOCK+0x28, 8, tag if parent == 0 else 0)
    mem.write(BLOCK+0xb8, 8, tag if parent == 1 else 0)
    mem.write(BLOCK+(0x60, 0x58, 0xe8)[parent], 8, lower)
    if shape in ("ring", "wrap", "empty"):
        head = 3 if shape == "wrap" else 0
        mem.put_bytes(CACHE+72, words(4, ROWS, head, 0 if shape == "empty" else 2))
        mem.write(ROWS+head*24+8, 8, BLOCK)
        mem.write(ROWS+((head+1) % 4)*24, 8, upper)
        return
    if shape == "null":
        mem.put_bytes(CACHE+72, words(TREE, 0, 0, 0))
        return
    depth = shape if isinstance(shape, int) else 1
    mem.put_bytes(CACHE+72, words(TREE, ROWS, depth, 2))
    left = right = ROWS
    for level in range(depth):
        lo = X.HEAP_BASE+0x2000+level*0x400
        hi = lo+0x200
        mem.write(left+0x118, 8, lo)
        mem.write(right+0x112, 2, 3)
        mem.write(right+0x118+3*8, 8, hi)
        left, right = lo, hi
    mem.write(left+0x112, 2, 0 if shape == "left-empty" else 6)
    mem.write(right+0x112, 2, 0 if shape == "right-empty" else 6)
    mem.write(left, 8, BLOCK)
    mem.write(right+0xb8+5*8, 8, upper)


class Reply(X.Machine):
    def __init__(self, image, start, data, patches=None):
        super().__init__(image, patches)
        self.start, self.data = start, data
        self.calls = {addr: getattr(self, key[1:-2]) for key, addr in DIRECT.items()
                      if key != "_Unwind_Resume"}
        for key, fn in (("9lock_slow", self.acquire), ("unlock_slow", self.release), ("now", self.now)):
            slot, addr = SLOTS[key]
            require(image.relative()[slot] == addr, "clock/lock slot")
            self.memory.statics[slot] = addr
            self.slots[addr] = fn

    def read_code(self, va, count):
        require(self.start <= va < self.start+len(self.data), "left reply body")
        if self.start == ENTRY:
            return super().read_code(va, count)
        return bytearray(self.data[va-self.start:va-self.start+count])

    def args(self):
        return [self.regs[x] for x in (X.RDI, X.RSI, X.RDX, X.RCX)]

    def step(self, row):
        if row.op == "cmpxchg":
            addr = self.address(row.a)
            old = self.regs[X.RAX] & 255
            require(row.width == 1 and old in (0, 1) and self.get(row.b, 1) == 1-old, "lock exchange")
            key = LOCKS[addr]
            require(self.held == (key if old else None), "lock order")
            if old and self.parked:
                self.memory.write(addr, 1, 3)
            observed = self.memory.read(addr, 1)
            self.trace.append([key, "release" if old else "acquire", observed])
            if observed == old:
                self.held = None if old else key
        return super().step(row)

    def acquire(self, m):
        addr, _, nanos, _ = self.args()
        require(self.memory.read(addr, 1) == 1 and nanos & 0xffffffff == 10**9, "untimed lock")
        self.held = LOCKS[addr]
        self.trace.append([self.held, "slow lock"])
        self.regs[X.RAX] = 1

    def release(self, m):
        addr, fair, _, _ = self.args()
        require(self.held == LOCKS[addr] and self.memory.read(addr, 1) == 3 and not fair & 255, "slow unlock")
        self.trace.append([self.held, "slow unlock"])
        self.memory.write(addr, 1, 0)
        self.held = None

    def contains(self, m):
        peers, ip, _, _ = self.args()
        require(peers == CTX+8 and ip & 0xffffffff == self.ip and self.held is None, "membership")
        self.trace.append(["known", self.known])
        self.regs[X.RAX] = int(self.known)

    def snapshot(self, m):
        out, peers, _, _ = self.args()
        require(peers == CTX+8 and self.held is None, "peers")
        self.memory.put_bytes(out, words(*PEERS))
        self.trace.append(["peers"])

    def now(self, m):
        require(self.held == "counter", "clock lock")
        self.memory.put_bytes(self.regs[X.RDI], struct.pack("<iII", *self.time))
        self.trace.append(["clock"])

    def reset(self, m):
        event, counter, _, _ = self.args()
        loc, length, a, b, advance = struct.unpack("<QQddB", self.memory.bytes_at(event, 33))
        require(self.held == "counter" and counter == COUNT+24 and loc == 0x938671 and
                (length, a, b) == (14, 0.01, 0.05), "reset context")
        self.trace.append(["reset", advance, self.memory.read(COUNT+376, 8)])

    def charge(self, m):
        counter, key, amount, limit = self.args()
        require(self.held == "counter" and counter == COUNT+24 and
                self.memory.bytes_at(key, 5) == struct.pack("<BI", 0, self.ip), "charge context")
        self.trace.append(["charge", amount, limit])
        self.regs[X.RAX] = int(self.limit)

    def range(self, m):
        out, rows, bounds, _ = self.args()
        require(self.held == "cache" and rows == CACHE+72, "range context")
        self.trace.append(["range", *struct.unpack("<QQB", self.memory.bytes_at(bounds, 17))])
        self.memory.put_bytes(out, ITERATOR)

    def collect(self, m):
        out, iterator, _, _ = self.args()
        require(self.held == "cache" and self.memory.bytes_at(iterator, 56) == ITERATOR, "iterator move")
        self.trace.append(["collect"])
        self.memory.put_bytes(out, words(*VECTOR))

    def reply(self, *, tag=0, ip="127.0.0.1", known=False, begin=11, end=20,
              limit=False, shape="wrap", parent=0, lower=10, upper=20, status=0,
              contention=0, clock=(1970, 1, 60, 0), period=60000, previous=0):
        self.memory.reset(0x6000)
        mem = self.memory
        self.trace, self.held = [], None
        self.known, self.limit, self.parked = known, limit, contention & 2
        self.ip = int.from_bytes(bytes(map(int, ip.split("."))), "little")
        year, day, seconds, nanos = clock
        self.time = (year*8192+day*16+1, seconds, nanos)
        mem.put_bytes(REQ, words(tag, begin, end))
        mem.put_bytes(CTX, words(CACHE, 1, 2, COUNT))
        mem.put_bytes(COUNT+368, words(period, previous))
        mem.put_bytes(CACHE+24, words(status, 100, 200, 300, 400, 500))
        for lock in LOCKS:
            mem.write(lock, 1, contention & 1)
        populate(mem, shape, parent, lower, upper)
        ret = self.run(self.start, {X.RDI: OUT, X.RSI: CTX, X.RDX: self.ip, X.RCX: REQ})
        require(ret == OUT and self.held is None, "return and lock balance")
        result = list(struct.unpack("<6Q", mem.bytes_at(OUT, 48)))
        # Compare only initialized payloads. An error without fields leaves
        # two inactive register words in the return slot.
        if result[0] == 3:
            size = 5 if result[1] == 0 or result[2] in (1, 5, 6) else 3
        else:
            size = 5 if result[0] == 4 else 6
        return [result[:size], self.trace, mem.read(COUNT+376, 8)]


class Stop(Exception):
    """A terminal resume or double panic call. Never enter the unwinder."""


class Cleanup(Reply):
    def __init__(self, image, start, data, sites):
        super().__init__(image, start, data)
        self.sites = sites
        self.memory.statics[SLOTS["panic_in_cleanup"][0]] = SLOTS["panic_in_cleanup"][1]

    def step(self, row):
        if row.op not in ("call", "calli"):
            return super().step(row)
        addr = row.target if row.op == "call" else self.get(row.a, 8)
        if addr == DIRECT["_Unwind_Resume"]:
            require(self.raised and self.regs[X.RDI] == self.exception and self.held is None,
                    "exception identity and lock release")
            raise Stop("resume")
        if addr == SLOTS["panic_in_cleanup"][1]:
            require(self.raised and self.double and self.held is not None, "second unwind")
            raise Stop("abort")
        second = self.raised and self.double and addr == SLOTS["unlock_slow"][1]
        if addr != self.fail and not second:
            return super().step(row)
        if second:
            lock, fair, _, _ = self.args()
            require(self.held == LOCKS[lock] and fair & 255 == 0, "throwing unlock")
        pc = row.va-self.start
        (landing, action), = [(p, a) for off, n, p, a in self.sites if off <= pc < off+n]
        require(landing > 0 and action == int(second), "missing cleanup entry")
        self.trace.append(["throw", addr, self.held])
        # The simulated unwinder has popped the call and restored this frame.
        # Preserve callee-saved words and supply only the ABI exception inputs.
        for reg in X.VOLATILE:
            self.regs[reg] = X.POISON
        self.regs[X.RAX] = self.exception + int(second)
        self.regs[X.RDX] = 0
        self.raised = True
        return self.start+landing

    def fault(self, addr, contention, double):
        self.fail, self.double, self.raised = addr, double, False
        self.exception = X.HEAP_BASE+0xb000
        owner = "cache" if addr in (DIRECT["5range17"], DIRECT["7collect17"]) else "counter"
        try:
            self.reply(contention=contention)
        except Stop as exc:
            ending = "abort" if double else "resume"
            require(str(exc) == ending and ["throw", addr, owner] in self.trace, "exception path")
            require(self.trace.count([owner, "release", 3 if contention & 2 else 1]) == 1,
                    "cleanup must release the correct guard once")
            return [ending, self.trace]
        raise ValueError("unexpected return")


def cleanup(image, target, model, frames):
    machines = [Cleanup(image, start, data, frame["sites"])
                for start, data, frame in zip((ENTRY, MODEL), (target, model), frames)]
    rows = []
    for addr in (SLOTS["now"][1], DIRECT["5reset17"], DIRECT["6charge17"],
                 DIRECT["5range17"], DIRECT["7collect17"]):
        for contention, double in ((0, False), (1, False), (2, False), (3, False), (2, True), (3, True)):
            a, b = [m.fault(addr, contention, double) for m in machines]
            require(a == b, "cleanup divergence")
            rows.append([addr, contention, double, a])
    return rows, machines


def cases():
    """Each input has an independently expected result, including error precedence."""
    for status in range(3):
        yield dict(tag=2, status=status), [status, 100, 200, 300, 400, 500]
    yield dict(tag=1), [4, *PEERS]
    ok = [3, 0, *VECTOR]
    for ip, allowed in (("127.0.0.1", True), ("127.0.0.2", False), ("10.255.255.255", True),
                        ("172.15.255.255", False), ("172.16.0.0", True), ("172.31.255.255", True),
                        ("172.32.0.0", False), ("192.168.2.3", True), ("192.169.0.1", False),
                        ("192.167.255.255", False), ("169.254.2.3", False), ("203.0.113.7", False)):
        for known in (False, True):
            yield dict(ip=ip, known=known), ok if known or allowed else [3, 1, 0]
    top = (1 << 64)-1
    yield dict(ip="203.0.113.9", begin=top, end=0), [3, 1, 0]
    yield dict(begin=top, end=0), [3, 1, 1, top, 0]
    yield dict(begin=0, end=top), [3, 1, 2]
    yield dict(begin=10, end=110, limit=True), [3, 1, 2]
    yield dict(begin=top-99, end=top, upper=top, lower=top-100), ok
    yield dict(begin=top, end=top, upper=top, lower=top-1), ok
    yield dict(begin=0, end=0, lower=0), [3, 1, 5, 0, 0]
    yield dict(ip="203.0.113.7", known=True, limit=True, shape="empty"), [3, 1, 3]
    for shape in ("empty", "null", "left-empty", "right-empty"):
        yield dict(shape=shape), [3, 1, 4]
    for shape in ("ring", "wrap", 0, 1, 2, 7, 8, 9):
        for parent in range(3):
            for begin, end, expected in ((10, 21, [3, 1, 5, 10, 10]), (9, 10, [3, 1, 5, 9, 10]),
                                         (11, 21, [3, 1, 6, 21, 20]), (11, 20, ok), (19, 19, ok)):
                yield dict(shape=shape, parent=parent, begin=begin, end=end), expected
    for clock in ((-400, 366, 86399, 0), (0, 60, 1, 0), (1969, 365, 86399, 999999999),
                  (1970, 1, 59, 999999999), (1970, 1, 60, 0), (2000, 60, 1, 1999999),
                  (2100, 60, 86399, 0), (2400, 366, 86399, 999999999)):
        for period in (1, 60000, 1 << 33):
            for previous in (0, 1, top):
                yield dict(clock=clock, period=period, previous=previous), ok


def epoch(case):
    from datetime import date
    year, day, seconds, nanos = case.get("clock", (1970, 1, 60, 0))
    if year < 1970:
        return 0
    days = (date(year, 1, 1)-date(1970, 1, 1)).days+day-1
    return ((days*86400+seconds)*1000+nanos//1000000)//case.get("period", 60000)


def evidence(case, expected, actual):
    value, events, current = actual
    require(value == expected, f"reply {case} {value} != {expected}")
    previous = case.get("previous", 0)
    tag = case.get("tag", 0)
    code = value[2] if value[:2] == [3, 1] else None
    charged = tag == 0 and code not in (0, 1, 2)
    contention = case["contention"]

    def lock(key, inner):
        seq = [[key, "acquire", contention & 1]]
        if contention & 1:
            seq.append([key, "slow lock"])
        seq.extend(inner)
        seq.append([key, "release", 3 if contention & 2 else 1])
        if contention & 2:
            seq.append([key, "slow unlock"])
        return seq

    trace = [["known", case.get("known", False)]] if not tag else (
        [["peers"]] if tag == 1 else lock("cache", []))
    if charged:
        begin, end = case.get("begin", 11), case.get("end", 20)
        bucket = epoch(case)
        trace.extend(lock("counter", [["clock"], ["reset", int(bucket > previous), max(bucket, previous)],
                                      ["charge", end-begin+1, 10000]]))
        previous = max(previous, bucket)
        if code != 3:
            trace.extend(lock("cache", [] if code is not None else [["range", begin, end, 0], ["collect"]]))
    require(trace == events and current == previous, f"event order or epoch {case} {events}")


def coverage(machine):
    start, body = machine.start, machine.data
    sizes = decode(start, body)[1]
    require(machine.seen <= sizes.keys(), "non-instruction entry")
    unseen = []
    for addr, size in sizes.items():
        if addr not in machine.seen:
            if unseen and unseen[-1][1] == addr-start:
                unseen[-1][1] += size
            else:
                unseen.append([addr-start, addr-start+size])
    return dict(reached=len(machine.seen), bytes=sum(sizes[a] for a in machine.seen), unseen=unseen)


def replay(image, target, model, frames):
    original, probe = Reply(image, ENTRY, target), Reply(image, MODEL, model)
    rows = []
    for case, expected in cases():
        for contention in range(4):
            sample = dict(case, contention=contention)
            result = original.reply(**sample)
            evidence(sample, expected, result)
            require(result == probe.reply(**sample), f"Rust divergence at {sample}")
            rows.append(json.dumps([sample, result], separators=(",", ":"))+"\n")
    normal = dict(cases=len(rows), target=coverage(original), model=coverage(probe))
    faults, machines = cleanup(image, target, model, frames)
    for plain, failure in zip((original, probe), machines):
        plain.seen.update(failure.seen)
        require(coverage(plain)["unseen"] == [], "unvisited instruction")
    return dict(normal=normal, faults=faults), "".join(rows).encode()


def measure():
    with TemporaryDirectory() as temp:
        obj = U.Object(C["build"](Path(temp)))
    result, body = compare(U.load_target(), obj)
    target = bytes.fromhex(result.pop("target"))
    sources = [HERE / "model.rs", HERE / "compiler.py", *sorted(C["CACHE"].rglob("*.rs")),
               *sorted(C["CACHE"].rglob("Cargo.*"))]
    result["sources"] = {str(p.relative_to(ROOT)): sha256(p.read_bytes()).hexdigest() for p in sources}
    result["target_sha256"] = U.SHA256
    result["target_body_sha256"] = sha256(target).hexdigest()
    result["model_body"] = body.hex()
    result["replay"], rows = replay(X.load_image(), target, body, result["frames"])
    result["traces_sha256"] = sha256(rows).hexdigest()
    return result, rows


if __name__ == "__main__":
    check_manifest()
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result, rows = measure()
    for file, data in (("records.json", (json.dumps(result, indent=2)+"\n").encode()), ("cases.jsonl", rows)):
        if args.write:
            (HERE / file).write_bytes(data)
        require((HERE / file).read_bytes() == data, file)
    print("Linux x86-64 #115", result["target_sha256"])
    print("0x5a5dbc0", result["instructions"], "instructions, raw equal", result["raw_equal"],
          "of 1729,", len(result["model_fields"]), "references, unwind equal",
          result["frames"][0] == result["frames"][1])
    print(result["replay"]["normal"])
    print(len(result["replay"]["faults"]), "fault cases, no unvisited instructions across both sets")
