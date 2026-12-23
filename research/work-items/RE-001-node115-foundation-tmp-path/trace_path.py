"""Compare the #115 and independent Rust tmp_path call boundaries offline."""
import struct

from byte_progress import require
from x86_115 import HEAP_BASE, Machine, RAX, RCX, RDI, RDX, RSI, RSP, R8

START, END, WRITER = 0x1502F90, 0x1503323, 0x15024A0
CONFIG, FORCE, SITE = 0x64F06C0, 0x63FC070, 0x63FC008
STATE, TOKEN, DROP = CONFIG + 80, 0x71000000, 0x71000100
OUT, NAME, LEAF, CONTENT, PRIMARY, FALLBACK, ERR, TABLE = (HEAP_BASE+256*i for i in range(8))
PREFIX = b"fu_write_string_to_file_tmp/"
SLOTS = {
    0x64E0918: CONFIG, 0x64DF9F0: 0x5C87D50, 0x64DF6E8: 0x141E3A0,
    0x64E0938: 0x5CAB560, 0x64E09B0: 0x5C8E8C0, 0x64DFCA8: 0x16815E0,
    0x64E0928: 0x1500A60, 0x64E0940: 0x5C8F4C0, 0x64DF4A0: 0x635DE30,
    0x64DF4C0: 0x1680CAB, 0x64E0978: 0x1501360, 0x64E09F0: START, 0x64E09F8: 0x5CA5110,
}


class Fault(Exception):
    pass


class Stop(Exception):
    pass


def triple(address, data):
    # Distinct spare capacity so deallocation by length fails the check.
    return struct.pack("<3Q", len(data)+17, address, len(data))


class Paths(Machine):
    def __init__(self, im, sites, obj=None, bindings=()):
        super().__init__(im)
        self.sites, self.obj = sites, obj
        self.real = {START}
        self.memory.statics = {slot: im.relative()[slot] for slot in SLOTS}
        self.calls = {0x1500B90: Paths.error, 0x63F0A50: Paths.resume}
        self.slots = {
            0x1501360: Paths.name, 0x141E3A0: Paths.format, 0x5C87D50: Paths.once,
            0x5CAB560: Paths.component, 0x5C8E8C0: Paths.view, 0x16815E0: Paths.utf8,
            0x1500A60: Paths.is_dir, 0x5C8F4C0: Paths.create, DROP: Paths.drop,
            0x635DE30: Paths.free, 0x1680CAB: Paths.abort, 0x5CA5110: Paths.write,
        }
        # Unplaced PC-relative fields are zero in the object. Resolve each
        # symbol at the operand read, without putting target bytes in the object.
        self.refs = {}
        for offset, kind, address, _ in bindings:
            pc = START + offset + 4
            if kind == 4:
                self.calls[pc] = self.calls[address]
            else:
                self.refs[pc] = address

    def read_code(self, va, count):
        if self.obj is not None and START <= va < END:
            return self.obj[va-START:va-START+count]
        return super().read_code(va, count)

    def address(self, operand):
        value = super().address(operand)
        return self.refs.get(value, value)

    def event(self, what):
        self.events.append(what)
        if what in self.faults:
            raise Fault

    def once(self):
        require((self.regs[RDI], self.regs[RSI], self.regs[RCX], self.regs[R8]) ==
                (STATE, 1, FORCE, SITE), "Once arguments")
        require(self.memory.read(self.memory.read(self.regs[RDX], 8), 8) == CONFIG, "cell")
        self.event("once")
        self.memory.statics[STATE] = 0

    def name(self):
        self.memory.put_bytes(self.regs[RDI], triple(LEAF, self.leaf))
        self.event("name")

    def format(self):
        mem = self.memory
        desc, args = self.regs[RSI], self.regs[RDX]
        first, fmt = struct.unpack("<QQ", mem.bytes_at(args, 16))
        require(fmt == 0x14FCB40, "owned Display")
        if desc == 0x44B7F0:
            require(mem.bytes_at(first, 24) == triple(LEAF, self.leaf), "leaf")
            address, role = NAME, "prefix"
        elif desc == 0x440E47:
            a, f, b, g = struct.unpack("<4Q", mem.bytes_at(args+16, 32))
            require(first == CONFIG+24 and f == g == 0x15EBBA0, "application directory")
            require(mem.bytes_at(a, 16) == struct.pack("<QQ", 0x465A0E, 3)
                    and mem.bytes_at(b, 16) == struct.pack("<QQ", NAME, len(self.input)), "slices")
            address, role = PRIMARY, "format1"
        else:
            require(desc == 0x438859 and mem.bytes_at(first, 24) ==
                    triple(PRIMARY, self.data[PRIMARY]), "complete primary")
            address, role = FALLBACK, "format2"
        self.event(role)
        mem.put_bytes(self.regs[RDI], triple(address, self.data[address]))
        mem.put_bytes(address, self.data[address])

    def component(self):
        self.i += 1
        mem, arg = self.memory, self.regs[RSI]
        addr = (PRIMARY, FALLBACK)[self.i-1]
        text = self.data[addr]
        require(mem.bytes_at(arg, 17) == struct.pack("<QQB", addr, len(text), 6)
                and mem.read(arg+56, 2) == 0x201
                and mem.read(arg+58, 1) == int(text.startswith(b"/")), "Components")
        self.components = arg
        end = text.rfind(b"/")
        self.parent = (addr, end)
        self.dir = self.parent if self.mode in (7, 8, 9) else (addr, len(text))
        self.event(f"component{self.i}")
        mem.write(self.regs[RDI], 1, self.mode if isinstance(self.mode, int) else 9)

    def view(self):
        require(self.regs[RDI] == self.components, "remaining components")
        self.event(f"view{self.i}")
        self.regs[RAX], self.regs[RDX] = self.parent
        if self.mode == "none":
            self.regs[RAX] = 0
        self.keep_rdx = True

    def utf8(self):
        require((self.regs[RSI], self.regs[RDX]) == self.parent, "parent slice")
        self.event(f"utf8{self.i}")
        self.memory.put_bytes(self.regs[RDI], struct.pack("<3Q", int(self.mode == "invalid"), *self.parent))

    def is_dir(self):
        require((self.regs[RDI], self.regs[RSI]) == self.dir, "directory probe")
        self.event(f"is_dir{self.i}")
        self.regs[RAX] = int(self.i > self.failed and self.exists)

    def create(self):
        require((self.regs[RSI], self.regs[RDX]) == self.dir and
                self.memory.bytes_at(self.regs[RDI], 5) == struct.pack("<IB", 0o777, 1), "creation")
        self.event(f"create{self.i}")
        self.regs[RAX] = 23 if self.i <= self.failed else 0

    def error(self):
        require(self.regs[RSI] == 23 and self.memory.bytes_at(self.regs[RDI], 16)
                == struct.pack("<QQ", *self.dir), "error capture")
        self.event(f"error{self.i}")
        self.regs[RAX] = ERR+8*self.i
        self.memory.write(self.regs[RAX], 8, TABLE)
        self.memory.write(TABLE, 8, DROP)

    def drop(self):
        addr = self.regs[RDI]
        require(addr in (ERR+8, ERR+16), "error identity")
        # Fallback success writes the return slot before dropping error 1.
        # On two failures the primary is moved only after both drops.
        wanted = triple(FALLBACK, self.data[FALLBACK]) if self.failed == 1 and not (
            self.faults and self.faults[0] != "drop1") else self.original
        require(self.memory.bytes_at(self.output, 24) == wanted, "return slot at error drop")
        self.event(f"drop{(addr-ERR)//8}")

    def free(self):
        addr, cap, flags = (self.regs[r] for r in (RDI, RSI, RDX))
        require((cap, flags) == (len(self.data[addr])+17, 0), "deallocation size and flags")
        self.event({LEAF: "free_leaf", NAME: "free_name", PRIMARY: "free1", FALLBACK: "free2"}[addr])

    def write(self):
        require((self.regs[RDI], self.regs[RSI], self.regs[RDX], self.regs[RCX]) ==
                (self.winner, len(self.data[self.winner]), CONTENT, 3), "staging write")
        self.event("write")
        raise Stop

    def resume(self):
        require(self.regs[RDI] == TOKEN, "exception identity")
        self.event("resume")
        raise Stop

    def abort(self):
        self.event("abort")
        raise Stop

    def step(self, row):
        self.path.append(row.va)
        if row.va == START:
            self.output = self.regs[RDI]
            self.original = self.memory.bytes_at(self.output, 24)
        stack = self.regs[RSP]
        try:
            return super().step(row)
        except Fault:
            site, = [s for s in self.sites if s["start"] < row.next <= s["end"]]
            require(site["landing"] is not None, "cleanup region")
            self.regs[RSP], self.regs[RAX] = stack, TOKEN
            return site["landing"]

    def case(self, failed, exists=False, mode=9, cold=False, writer=False,
             root=b"/n/", leaf=b"/run", faults=()):
        self.path = []
        self.failed, self.exists, self.mode = failed, exists, mode
        self.faults, self.i, self.events = faults, 0, []
        self.leaf, self.input = leaf, PREFIX+leaf if writer else leaf
        path = root+b"/tmp/"+self.input
        self.data = {LEAF: leaf, NAME: self.input, PRIMARY: path, FALLBACK: b"/tmp/"+path}
        self.winner = FALLBACK if failed == 1 else PRIMARY
        self.memory.reset(2048)
        self.memory.statics[STATE] = 3 if cold else 0
        self.memory.put_bytes(LEAF if writer else NAME, leaf)
        expected = ["name", "prefix", "free_leaf"] if writer else []
        if cold:
            expected.append("once")
        for j in range(1, min(failed+1, 2)+1):
            checks = ["format", "component"]
            if mode not in (0, 6, 10, 255):
                checks.append("view")
                if mode != "none":
                    checks.append("utf8")
            checks.append("is_dir")
            if j <= failed or not exists:
                checks.append("create")
            if j <= failed:
                checks.append("error")
            expected += [f"{label}{j}" for label in checks]
        if failed == 1:
            expected += ["drop1", "free1"]
        elif failed == 2:
            expected += ["drop2", "free2", "drop1"]
        if faults:
            at = faults[0]
            expected = expected[:expected.index(at)+1]
            if at.endswith("2") and at != "format2":
                expected.append("free2")
            if at.endswith("2"):
                expected.append("drop1")
            expected += ["abort"] if len(faults) == 2 else ["free1", "resume"]
        elif writer:
            expected += ["free_name", "write"]
        try:
            if writer:
                self.run(WRITER, {RDI: CONTENT, RSI: 3, RDX: OUT, RCX: 4})
                raise AssertionError("passed write boundary")
            result = self.run(START, {RDI: OUT, RSI: NAME, RDX: len(self.input)})
            require(not faults and result == OUT and self.memory.bytes_at(OUT, 24) ==
                    triple(self.winner, self.data[self.winner]), "returned owner")
        except Stop:
            require(bool(faults) or writer, "unexpected stop")
        require(self.events == expected, f"events {self.events!r}, expected {expected!r}")
        return self.events, self.path


def exercise(im, sites, obj, bindings):
    target = Paths(im, sites)
    rebuild = Paths(im, sites, obj, bindings)
    cases = []
    for failed in range(3):
        for exists in (True, False):
            cases.append(dict(failed=failed, exists=exists, writer=True, cold=exists, leaf=b"12_34"))
            cases.append(dict(failed=failed, exists=exists, root=b"", leaf=b""))
        for mode in (0, 6, 7, 8, 9, 10, 255, "none", "invalid"):
            cases.append(dict(failed=failed, mode=mode, root="rel/é/".encode(), cold=True))
    for i in (1, 2):
        for stage in ("component", "view", "utf8", "is_dir", "create", "error", "drop"):
            cases.append(dict(failed=2, faults=(f"{stage}{i}",)))
    cases.extend([dict(failed=1, faults=("drop1",)), dict(failed=1, faults=("format2",)),
                  dict(failed=2, faults=("drop2", "drop1")), dict(failed=2, faults=("format2", "drop1"))])
    for case in cases:
        require(target.case(**case) == rebuild.case(**case), "target/object trace mismatch")
    require(target.steps == rebuild.steps and target.seen == rebuild.seen, "instruction paths")
    return dict(cases=len(cases), steps_per_body=target.steps,
                helper_instructions=len([p for p in target.seen if START <= p < END]),
                writer_instructions=len([p for p in target.seen if WRITER <= p < START]))
