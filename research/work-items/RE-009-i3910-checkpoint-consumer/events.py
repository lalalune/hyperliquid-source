"""Compare the decoded #115 and compiler sections on synthetic EvmState-shaped inputs."""
from dataclasses import dataclass, replace
from hashlib import sha256
from struct import pack

import x86_115 as x
from byte_progress import require

EMPTY = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
DB = x.HEAP_BASE
STATE = DB + 0x2000
STORAGE = DB + 0x1210
WORD = 1 << 256
HIGH = 1 << 255


def word(n):
    return n.to_bytes(32, "little")


def address(i):
    return bytes((i + j * 17) % 256 for j in range(20))


def index(i):
    return word((i * 29 + 7) | HIGH | (i << 112))


@dataclass(frozen=True)
class Account:
    bucket: int
    status: int = 4
    balance: int = 1
    nonce: int = 0
    code_hash: bytes = EMPTY
    # Physical bucket, original value, current value, is_cold.
    slots: tuple = ((1, 0, 1, 0),)
    code_strong: int = 0
    original_strong: int | None = None
    null_ctrl: bool = False


def cases():
    a = Account(0)
    yield "unallocated", [], []
    yield "reserved", [], ["free outer"]
    yield "untouched", [replace(a, status=2)], ["free slots:0", "free outer"]
    yield "selfdestruct", [replace(a, status=6)], [
        "once", "remove_account 0", "remove_batch 0", "free slots:0", "free outer"]
    yield "already initialized", [replace(a, status=7)], [
        "remove_account 0", "remove_batch 0", "free slots:0", "free outer"]
    yield "empty result", [replace(a, balance=0)], ["commit 0", "free slots:0", "free outer"]
    yield "no slots", [replace(a, slots=())], ["commit 0", "free outer"]
    yield "reserved slots", [replace(a, slots=())], ["commit 0", "free slots:0", "free outer"]
    yield "zero hash differs", [replace(a, balance=0, code_hash=bytes(32))], [
        "commit 0", "update 0 1 1", "free slots:0", "free outer"]
    yield "original after slots", [replace(a, original_strong=1)], [
        "commit 0", "update 0 1 1", "free slots:0", "drop original:0", "free box:0", "free outer"]
    yield "sparse buckets and drops", [
        Account(0, status=0, code_strong=1, original_strong=2),
        Account(2, status=6, code_strong=2, original_strong=1),
        Account(16, status=6, slots=()),
        Account(33, status=0x45, original_strong=0,
                slots=((0, 7, 7, 1), (3, 12, 0, 1), (17, 0, HIGH, 0),
                       (36, HIGH, HIGH + 4, 1), (63, HIGH, 0, 0))),
        Account(63, status=4, original_strong=1, balance=0),
    ], [
        "drop code:0", "free slots:0", "free box:0",
        "once", "remove_account 2", "remove_batch 2", "free slots:2",
        "drop original:2", "free box:2", "remove_account 16", "remove_batch 16",
        "commit 33", "remove_slot 33 3", f"update 33 17 {HIGH}", f"update 33 36 {HIGH + 4}",
        "remove_slot 33 63", "free slots:33", "free box:33",
        "commit 63", "free slots:63", "drop original:63", "free box:63", "free outer",
    ]
    # Corruption probes of decoded machine code only. Never construct invalid Rust values.
    yield "invalid slot niche", [replace(a, slots=((0, 0, 1, 2), (1, 1, 0, 0)))], [
        "commit 0", "free slots:0", "free outer"]
    yield "invalid account niche", [replace(a, null_ctrl=True, slots=()), Account(40, slots=())], [
        "drop tuple:40", "free outer"]
    for i in range(32):
        bit = 1 << (i * 8 + 7)
        mutated = bytearray(EMPTY)
        mutated[i] ^= 1
        for field, item in [
                ("balance", replace(a, balance=bit)),
                ("hash", replace(a, balance=0, code_hash=bytes(mutated)))]:
            yield f"{field}[{i}]", [item], [
                "commit 0", "update 0 1 1", "free slots:0", "free outer"]
        yield f"value[{i}]", [replace(a, slots=(
            (0, bit, bit, 1), (2, bit, 0, 0), (16, 0, bit, 1), (35, 7, 7 | bit, 0)))], [
            "commit 0", "remove_slot 0 2", f"update 0 16 {bit}", f"update 0 35 {7 | bit}",
            "free slots:0", "free outer"]
    for i in range(8):
        yield f"nonce[{i}]", [replace(a, balance=0, nonce=128 << (i * 8))], [
            "commit 0", "update 0 1 1", "free slots:0", "free outer"]


@dataclass
class Section:
    entry: int
    blob: bytes
    roles: dict
    indirect: dict

    def offset(self, va):
        if self.entry <= va < self.entry + len(self.blob):
            return va - self.entry
        raise x.EvidenceError(f"unexpected read {va:#x}")


class Terminal(Exception):
    """A modeled unwind reaches an external non-returning call."""


def run(section, name, accounts, failures=(), frame=None):
    # Inject an exception only at a call with a landing pad in this section's LSDA.
    # No captured helper runs. Its behavior after taking ownership remains opaque.
    pending = list(failures)
    exception = 0x1BADFEED

    class FixtureMachine(x.Machine):
        def step(self, row):
            if pending and row.op in ("call", "calli"):
                dest = row.target if row.op == "call" else self.address(row.a)
                if dest == section.roles[pending[0]]:
                    offset = row.va - section.entry
                    pad, = [(land, action) for lo, n, land, action in frame["sites"] if lo <= offset < lo + n]
                    land, action = pad
                    require(land > 0 and (action == 0 if len(pending) == len(failures)
                                         else frame["filters"].get(action) == (-1,)), "landing pad")
                    events.append("throw " + pending.pop(0))
                    self.stub(lambda _: None)
                    self.regs[x.RAX] = exception
                    self.regs[x.RDX] = 0
                    return section.entry + land
            return super().step(row)

    machine = FixtureMachine(section)
    m = machine.memory
    dbrow = {}
    tuple_at = {}
    strong = {}
    allocations = {}
    events = []

    def table(base, size, rows, label, reserve):
        # The ctrl group and mirrored suffix are the only table metadata read here.
        if not rows and not reserve:
            m.put_bytes(base, b"\xff" * 16)
            return pack("<5Q", base, 0, 0, 0, 0)
        ctrl = base + 64 * size
        tags = bytearray(b"\xff" * 64)
        for i, row in rows.items():
            require(len(row) == size, "bucket width")
            data = ctrl - (i + 1) * size
            m.put_bytes(data, row)
            tags[i] = i & 0x7f
            if size == 168:
                tuple_at[data] = i
        m.put_bytes(ctrl, tags + tags[:16])
        allocations[base] = (ctrl + 80 - base, label)
        return pack("<5Q", ctrl, 63, 56 - len(rows), len(rows), 0)

    def arc(ptr, count, which):
        if not count:
            return 0
        m.write(ptr, 8, count)
        strong[ptr] = (count, which)
        return ptr

    outer = {}
    for a in accounts:
        i = a.bucket
        base = DB + 0x10000 + i * 0x4000
        entries = {j: index(j) + word(old) + word(now) + pack("<IB3x", 1, cold)
                   for j, old, now, cold in a.slots}
        storage = table(base, 104, entries, f"slots:{i}", name == "reserved slots")
        current = arc(base + 0x2100, a.code_strong, f"code:{i}")
        box = 0
        if a.original_strong is not None:
            box = base + 0x2000
            original = arc(base + 0x2200, a.original_strong, f"original:{i}")
            m.put_bytes(box, bytes(72) + pack("<QQ", original, 0))
            allocations[box] = (88, f"box:{i}")
        # Deliberately supply different input and returned fields to the opaque
        # account hook, to test which of them the consumer actually inspects.
        info = word(WORD - 1 - i) + bytes([i]) * 32 + pack("<QQQ", 100 + i, current, 0)
        result = word(a.balance) + a.code_hash + pack("<Q", a.nonce)
        dbrow[address(i)] = (i, info, result)
        outer[i] = (address(i) + bytes(4) + (bytes(40) if a.null_ctrl else storage)
                    + info + pack("<QIB3x", box, 1, a.status))

    m.put_bytes(STATE, table(DB + 0x4000, 168, outer, "outer", name == "reserved"))
    m.put_bytes(DB, bytes(0x1b18))
    addr = section.roles
    m.statics[addr["empty_lo"]] = int.from_bytes(EMPTY[:16], "little")
    m.statics[addr["empty_hi"]] = int.from_bytes(EMPTY[16:], "little")
    m.statics[addr["state"]] = 0 if name == "already initialized" else 3
    keys = {index(j): j for j in range(64)}

    def hook(role):
        def invoke(vm):
            di, si, dx, cx = [vm.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX)]
            vm.regs[x.RAX] = x.POISON
            if role in ("memcpy", "memmove"):
                require(dx in (144, 168), "copy length")
                m.copy(di, si, dx)
                vm.regs[x.RAX] = di
            elif role == "commit_account":
                i, info, output = dbrow[m.bytes_at(dx, 20)]
                require(si == DB and m.bytes_at(cx, 88) == info, "account inputs")
                m.put_bytes(di, output)
                vm.regs[x.RAX] = di
                events.append(f"commit {i}")
            elif role in ("remove_account", "remove_batch"):
                require(di == (DB if role == "remove_account" else STORAGE), "deletion table")
                require(role != "remove_batch" or dx == 20, "prefix width")
                i = dbrow[m.bytes_at(si, 20)][0]
                events.append(f"{role} {i}")
            elif role in ("remove_slot", "update"):
                require(di == STORAGE, "slot table")
                i = dbrow[m.bytes_at(si + 32, 20)][0]
                j = keys[m.bytes_at(si, 32)]
                value = f" {m.read(dx, 32)}" if role == "update" else ""
                events.append(f"{role} {i} {j}{value}")
            elif role == "once":
                require(di == addr["state"] and si == 1 and cx == addr["vtable"]
                        and vm.regs[x.R8] == addr["location"]
                        and m.read(m.read(dx, 8), 8) == addr["mode"], "lazy arguments")
                m.statics[di] = 0
                events.append("once")
            elif role == "drop_slow":
                ptr = m.read(di, 8)
                require(m.read(ptr, 8) == 0, "arc last strong")
                events.append(f"drop {strong[ptr][1]}")
            elif role == "sdallocx":
                size, kind = allocations.pop(di)
                require(size == si and dx == 0, "deallocation layout")
                events.append(f"free {kind}")
            elif role == "drop_table":
                require(m.read(di, 8) == DB + 0x10000 + 64 * 104 and m.read(di + 8, 8) == 63,
                        "slot table drop")
                events.append(role)
            elif role == "drop_box":
                require(di == DB + 0x12000, "original info drop")
                events.append(role)
            elif role in ("drop_inner", "drop_outer"):
                base, stride = (DB + 0x10000, 104) if role == "drop_inner" else (DB + 0x4000, 168)
                require(m.read(di, 8) == 16 and m.read(di + 8, 8) == stride * 64 + 80 and
                        m.read(di + 16, 8) == base and m.read(di + 56, 8) == 1, "iterator cleanup")
                events.append(role)
            elif role in ("resume", "panic_in_cleanup"):
                require(role != "resume" or di == exception, "exception pointer")
                events.append(role)
                raise Terminal
            elif role == "drop_tuple":
                events.append(f"drop tuple:{tuple_at[di]}")
            else:
                raise ValueError(f"unexpected hook {role}")
        return invoke

    for role, pointer in section.indirect.items():
        m.statics[addr[role]] = pointer
        machine.slots[pointer] = hook(role)
    for role in ("remove_account", "remove_batch", "remove_slot", "update", "drop_tuple",
                 "drop_table", "drop_box", "drop_inner", "drop_outer", "resume"):
        machine.calls[addr[role]] = hook(role)
    try:
        machine.run(section.entry, {x.RDI: DB, x.RSI: STATE})
    except Terminal:
        require(bool(failures) and not pending, "unexpected unwind exit")
        return events, machine.seen
    require(not pending, "missed injected failure")
    require(not allocations, "unreleased modeled allocations")
    require(all(m.read(ptr, 8) == count - 1 for ptr, (count, _) in strong.items()), "arc count")
    return events, machine.seen


def unwind_cases():
    a = Account(0, original_strong=0, slots=((0, 1, 9, 1), (37, 6, 0, 0)))
    destruct = replace(a, status=6, code_strong=1)
    tail = ["drop_box", "drop_outer", "resume"]
    for fail, before in [("once", []), ("remove_account", ["once"]),
                         ("remove_batch", ["once", "remove_account 0"])]:
        yield destruct, (fail,), before + ["throw " + fail, "drop code:0", "drop_table"] + tail
    yield a, ("commit_account",), ["throw commit_account", "drop_table"] + tail
    erase = replace(a, slots=((0, 1, 0, 0), (37, 6, 0, 0)))
    for obj, fail in [(a, "update"), (erase, "remove_slot")]:
        yield obj, (fail,), ["commit 0", "throw " + fail, "drop_inner"] + tail
    skipped = replace(a, status=0, code_strong=1)
    yield skipped, ("drop_slow",), ["throw drop_slow", "drop_table"] + tail
    for obj, before in [(replace(a, status=0, original_strong=1), []),
                        (replace(a, original_strong=1), ["commit 0", "update 0 0 9", "remove_slot 0 37"])]:
        yield obj, ("drop_slow",), before + [
            "free slots:0", "throw drop_slow", "free box:0", "drop_outer", "resume"]
    yield skipped, ("drop_slow", "drop_box"), [
        "throw drop_slow", "drop_table", "throw drop_box", "panic_in_cleanup"]
    yield destruct, ("once", "drop_slow"), ["throw once", "throw drop_slow", "panic_in_cleanup"]


def check(target, compiler, target_frame, compiler_frame):
    observed = [set(), set()]
    digest = sha256()
    count = 0
    for name, accounts, expected in cases():
        for i, section in enumerate((target, compiler)):
            events, seen = run(section, name, accounts)
            require(events == expected, f"trace {name} section {i}: {events}")
            observed[i].update(seen)
        if count < 13:
            print(name, expected)
        digest.update((name + "\n" + "\n".join(expected) + "\n").encode())
        count += 1
    print("static fixtures", count, "traces SHA256", digest.hexdigest())
    print("distinct instructions visited", *[len(s) for s in observed])
    for account, faults, expected in unwind_cases():
        for i, (section, frame) in enumerate(((target, target_frame), (compiler, compiler_frame))):
            accounts = [account, Account(40, slots=())]
            events, seen = run(section, "unwind", accounts, faults, frame)
            require(events == expected, f"unwind {faults} section {i}: {events}")
            observed[i].update(seen)
        print("LSDA scenario", expected)
    print("including modeled unwinds", *[len(s) for s in observed])
    return observed


def mutations(target):
    # Change conditions and input widths independently of any code digest or byte mask.
    controls = [
        (0x38c33c2, 1, 4, 2, "untouched"),
        (0x38c33ca, 1, 2, 1, "selfdestruct"),
        (0x38c351b, 1, 20, 19, "selfdestruct"),
        (0x38c3463, 0, 0x75, 0x74, "nonce[7]"),
        (0x38c3497, 1, 0x84, 0x85, "empty result"),
        (0x38c36fe, 7, 2, 3, "invalid slot niche"),
        (0x38c3772, 1, 0x84, 0x85, "value[31]"),
        (0x38c37ee, 1, 0x84, 0x85, "value[0]"),
    ]
    fixtures = {n: (data, expected) for n, data, expected in cases()}
    for va, off, old, new, case in controls:
        pos = va + off - target.entry
        raw = bytearray(target.blob)
        require(raw[pos] == old, hex(va))
        raw[pos] = new
        accounts, expected = fixtures[case]
        try:
            events, _ = run(replace(target, blob=bytes(raw)), case, accounts)
            rejected = events != expected
        except ValueError as error:
            require(str(error) == "prefix width", "unexpected fixture validation error")
            rejected = True
        require(rejected, f"surviving mutant {va:#x}")
        print("rejected", hex(va), case, hex(old), "->", hex(new))
