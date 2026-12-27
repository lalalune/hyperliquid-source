"""RE-010 #3924. Synthetic deploy differential, using only Python to interpret the #115 ELF."""
import subprocess

import x86_115 as x
from unwind_compare_115 import require

START, END, TABLE = 0x29467e0, 0x2947ff0, 0x5fe548
ACCOUNT, DISPATCH = 0x2a8a770, 0x2c47660
TREE = (0x246cae0, 0x246cb30, 0x246c950, 0x246ca90, 0x246cbd0)
RING = (0x24eb5e0, 0x24f1e20, 0x24edf30, 0x24f65b0, 0x24f5750)
VECS = (0x2321f50, 0x2323810, 0x2323690, 0x2322c30, 0x23224f0, 0x2322930)
DIRECT = (ACCOUNT, DISPATCH, *TREE, *RING, *VECS, 0x2932e00, 0x2931bf0, 0x2930eb0)
SLOTS = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
         0x64df4c0: 0x1680cab, 0x64df710: 0x141e750}

# One actual account hit in a synthetic table. Assume completed initialization
# for the cached fallback. Neither private state nor a captured heap is used.
FALLBACK_GOT, FALLBACK = 0x64e71a8, 0x64fd9b0
MEMCPY, COPY_HOOK = 0x64df508, 0xba000000
OUT = x.HEAP_BASE
ACTION, USER, STATE, RECORD = OUT + 0x100, OUT + 0x200, OUT + 0x400, OUT + 0x1000
INPUT, ARENA, LIMIT = OUT + 0x2000, OUT + 0x9000, OUT + 0x18000
ITERATORS = (0x25167b0, 0x25179b0, 0x2517390)
REAL = frozenset([ACCOUNT, *TREE, *RING, *VECS, *ITERATORS, SLOTS[0x64df710]])


class Trace(x.Machine):
    """Record the index at each table load. Three proxy arms share a landing."""

    def step(self, row):
        if row.va in (0x2946856, 0x29475fc):
            self.indices.append((self.regs[x.RCX], self.regs[x.RAX]))
        return super().step(row)


def machine(image, patches=None):
    cpu = Trace(image, patches)
    cpu.memory.statics = {**SLOTS, FALLBACK_GOT: FALLBACK, FALLBACK + 0x40: 0, MEMCPY: COPY_HOOK}
    cpu.real = REAL
    return cpu


def advance(address, count):
    return (address + count + 15) & ~15


class AllocError(Exception):
    """Reached raw_vec::handle_error. The interpreter stops before its body."""


class Case:
    """Project only initialized fields. Treat pointers and padding separately."""

    def __init__(self, cpu, fields, class_id, bits, fail_at=None):
        self.cpu = cpu
        self.m = m = cpu.memory
        self.source = INPUT
        self.allocated = {}
        self.alignment = {}
        self.fail_at = fail_at
        self.failed_size = None
        self.sent = 0
        self.next = ARENA
        self.fields = fields
        self.class_id, self.bits = class_id, bits
        m.reset(LIMIT - OUT)
        cpu.seen.clear()
        cpu.indices = []
        cpu.steps = 0
        cpu.unsupported_flags.clear()
        cpu.xmm = [x.POISON | x.POISON << 64] * 16
        m.put_bytes(USER, b"\x6d" * 20)
        m.write(STATE + 0x970, 8, RECORD)
        m.write(STATE + 0x978, 8, 1)
        m.put_bytes(RECORD + 0x48, m.bytes_at(USER, 20))
        m.write(RECORD + 8 + 0x3c, 1, class_id)
        m.write(STATE + 0x7b8, 1, bits & 1)
        m.write(STATE + 0x7b9, 1, bits >> 1)
        self.project(ACTION, True)
        self.before = m.bytes_at(ACTION, self.source - ACTION)
        cpu.calls = {DISPATCH: self.dispatch}
        cpu.slots = {SLOTS[0x64df480]: self.allocate, COPY_HOOK: self.copy,
                     SLOTS[0x64df498]: self.on_error}

    def allocate(self, cpu):
        size = cpu.regs[x.RDI]
        require(size > 0 and self.next + size <= LIMIT, "allocation size")
        if self.fail_at == len(self.allocated):
            self.failed_size = size
            cpu.regs[x.RAX] = 0
            return
        self.allocated[self.next] = size
        cpu.regs[x.RAX] = self.next
        self.next = advance(self.next, size)

    def copy(self, cpu):
        dst, src, count = (cpu.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        require(self.allocated.get(dst) == count and INPUT <= src < src+count <= self.source,
                "memcpy bounds")
        self.m.copy(dst, src, count)
        cpu.regs[x.RAX] = dst

    def on_error(self, cpu):
        require(self.fail_at is not None and self.failed_size == cpu.regs[x.RSI], "error size")
        raise AllocError(cpu.regs[x.RDI], cpu.regs[x.RSI])

    def data(self, at, value, seed):
        if seed:
            self.m.put_bytes(at, value)
        else:
            require(self.m.bytes_at(at, len(value)) == value, f"cloned payload at {at:#x}")

    def vector(self, at, count, stride, align, seed):
        size = count * stride
        if seed:
            # Deliberate spare capacity in the source, even for empty vectors.
            cap = count + (19 if stride == 1 else 7)
            ptr = self.source
            self.source = advance(ptr, cap * stride)
            require(self.source <= ARENA, "source arena")
            for i, v in enumerate((cap, ptr, count)):
                self.m.write(at + i*8, 8, v)
            return ptr
        cap, ptr, length = (self.m.read(at + i*8, 8) for i in range(3))
        require(cap == length == count, f"lengths {cap} {length} {count}")
        if not size:
            require(ptr == align, "empty pointer")
        else:
            require(self.allocated.get(ptr) == size and ptr % align == 0 and ptr not in self.alignment,
                    "shared or wrong-sized storage")
            self.alignment[ptr] = align
        return ptr

    def field(self, at, kind, value, seed):
        if kind == "b":
            self.data(at, bytes.fromhex(value), seed)
        elif kind == "m":
            require(value in ("r", "t"), "map")
            # An empty BTreeMap has no initialized height.
            words = (0, 8, 0, 0) if value == "r" else (1 << 63, 0, None, 0)
            for i, word in enumerate(words):
                if word is not None:
                    self.data(at + 8*i, word.to_bytes(8, "little"), seed)
        elif kind in ("w", "o"):
            contents = value.split(",") if kind == "w" and value else list(value)
            stride, sub = (24, "s") if kind == "w" else (32, "m")
            ptr = self.vector(at, len(contents), stride, 8, seed)
            for i, row in enumerate(contents):
                self.field(ptr + stride*i, sub, row, seed)
        else:
            if kind == "v":
                a, b, c, value = value.split(".")
                stride, align, used = int(a), int(b), int(c)
            else:
                require(kind == "s", "format")
                stride = align = used = 1
            payload = bytes.fromhex(value)
            require(0 < used <= stride and len(payload) % used == 0, "row bounds")
            count = len(payload) // used
            ptr = self.vector(at, count, stride, align, seed)
            if stride == used:
                if count:
                    self.data(ptr, payload, seed)
            else:
                for i in range(count):
                    self.data(ptr + i*stride, payload[i*used:(i+1)*used], seed)

    def project(self, base, seed):
        for desc in self.fields.split(";"):
            name, value = desc.split("=")
            offset = int(name[1:])
            size = {"m": 32, "b": len(value)//2}.get(name[0], 24)
            require(0 <= offset < offset+size <= 160, "action extent")
            self.field(base + offset, name[0], value, seed)

    def dispatch(self, cpu):
        out, state, user, dst = (cpu.regs[i] for i in (x.RDI, x.RSI, x.RDX, x.RCX))
        require((out, state, user) == (OUT, STATE, USER) and
                cpu.regs[x.RSP] < dst < dst+160 <= x.STACK_TOP and not self.sent, "dispatch arguments")
        self.project(dst, False)
        require(set(self.alignment) == set(self.allocated), "unowned allocation")
        self.sent += 1
        self.m.write(OUT, 1, 0xf if self.error else 0xe)
        if self.error:
            self.m.write(OUT + 16, 2, 0x1a1)
        cpu.regs[x.RAX] = OUT

    def run(self, k, code):
        self.error = k % 2
        ret = self.cpu.run(START, {x.RDI: OUT, x.RSI: ACTION, x.RDX: USER, x.RCX: STATE})
        require(ret == OUT and self.before == self.m.bytes_at(ACTION, self.source - ACTION),
                "return pointer or changed input")
        require(ACCOUNT in self.cpu.seen and 0x2a8a850 in self.cpu.seen, "no account hit")
        allowed = self.class_id < 3 or bool(self.bits & (1 if self.class_id == 4 else 2))
        require(self.sent == int(allowed) and (allowed or not self.allocated), "gate")
        require(code == ("DE"[self.error] if allowed else "C"), "Rust gate")
        tag = self.m.read(OUT, 1)
        require(tag == (0xe if code == "D" else 0xf), "reply tag")
        if tag == 0xf:
            require(self.m.read(OUT + 16, 2) == (0x185 if code == "C" else 0x1a1), "error payload")


def validate_projection(image, vectors):
    cpu = machine(image)
    seen, cells, errors_seen = set(), set(), set()
    specs = {}
    total = rejected = dispatches = allocations = failures = steps = 0
    for line in vectors.decode().splitlines():
        a, b, c, results, fields = line.split("\t")
        tag, sub, k = int(a), int(b), int(c)
        key = (tag, sub, k)
        require(key not in specs and len(results) == 20 and
                fields.startswith(f"b0={tag:02x};"), "shape")
        specs[key] = (fields, results)
        for i, code in enumerate(results):
            case = Case(cpu, fields, i//4, i%4)
            try:
                case.run(k, code)
            except (ValueError, x.Halt) as e:
                raise ValueError(f"{key}, class {i//4}, flags {i%4}: {e}") from e
            expected = [(TABLE, tag)] if case.sent else []
            if case.sent and tag == 17 and sub < 7:
                expected.append((TABLE+72, sub))
            require(cpu.indices == expected, "table indices")
            cells.update(cpu.indices)
            total += 1
            dispatches += case.sent
            rejected += code == "C"
            allocations += len(case.allocated)
            steps += cpu.steps
            seen.update(cpu.seen)
            if i == 0:
                # Fail each allocation once and compare the handler's size and alignment
                # with the corresponding success path. Stop at the error boundary.
                for j, (ptr, size) in enumerate(case.allocated.items()):
                    bad = Case(cpu, fields, 0, 0, fail_at=j)
                    try:
                        bad.run(k, code)
                    except AllocError as err:
                        require(err.args == (case.alignment[ptr], size) and not bad.sent, "error layout")
                        errors_seen.update(cpu.seen)
                        failures += 1
                        continue
                    raise ValueError("did not reach allocation error")
    require(set(specs) == {(tag, sub, k) for tag in range(18)
                           for sub in range(8 if tag == 17 else 1) for k in range(4)}, "variants")
    require((total, rejected, dispatches) == (2000, 400, 1600) and REAL <= seen, "coverage")
    require(len(cells) == 25 and (allocations, failures) == (1936, 121), "allocation or table coverage")
    controls = [
        (0x294681e, 4, 3, (3, 0, 1), 4, 1),
        (0x294683d, 3, 2, (3, 0, 1), 2, 0),
        (0x2946b9b, 22, 21, (11, 0, 2), 0, 0),
        (0x2946caf, 16, 15, (4, 0, 2), 0, 0),
    ]
    for at, old, new, key, class_id, bits in controls:
        require(cpu.read_code(at, 1)[0] == old, "mutation position")
        fields, results = specs[key]
        bad = Case(machine(image, {at: new}), fields, class_id, bits)
        try:
            bad.run(key[2], results[class_id*4+bits])
        except ValueError as e:
            require(str(e) == "gate" or "cloned payload" in str(e), str(e))
            continue
        raise ValueError(f"missed behavior mutation {hex(at)}")
    return dict(projections=len(specs), cases=total, accepted=dispatches, rejected=rejected,
                steps=steps, entries=len(REAL), table_cells=len(cells),
                unique_deploy_instructions=sum(START <= a < END for a in seen),
                with_allocation_failures=sum(START <= a < END for a in seen | errors_seen),
                allocations=allocations, allocation_errors=failures, behavior_mutations=len(controls))


def differential(image, exe):
    vectors = subprocess.check_output([str(exe)])
    return vectors, validate_projection(image, vectors)
