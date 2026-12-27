"""RE-001 #3925. Interpret #115 rename, both lookup paths and cleanup pads offline."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import foundation_lsda_call_site as lsda
import x86_115 as x

EXPECTED_OFFLINE_LOG_SHA256 = '86dbf93da372226e02355db2741614f6f6b9d068ccc10de5f5c0e7317dabbf15'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
    raise AssertionError('offline.log exact mismatch')


SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, VALIDATE, END = 0x366B0D0, 0x366B350, 0x366B4F9
GET, MUT = 0x4716880, 0x4717A10
FREE, LOWER, BCMP = 0x64DF4A0, 0x64DF650, 0x64DF9F8
RESUME, EXCEPTION = 0x63F0A50, 0x110011
PADS = {0x366B0FE: 0x366B329, 0x366B1E7: 0x366B324}
TESTS = ROOT / "src/vaults/tests"
OUT, TRACKER, MASTER, ACTION, ENTRIES, ROWS, INPUT, OLD, TEMP = (
    x.HEAP_BASE + i * 0x100 for i in (0, 1, 2, 3, 4, 6, 8, 9, 12)
)
OWNER = bytes(range(20))
CHILD = bytes(range(40, 60))
LABELS = ["Alpha", "bETA", "six"]
NONE = 1 << 63


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def bindings(image):
    for start, end in [(START, VALIDATE), (VALIDATE, END), (GET, GET + 205),
                       (MUT, MUT + 205), (0x2C03970, 0x2C03EC2)]:
        check(image.exact_fde(start) == (start, end), hex(start))
    rows = x.decode_range(image, START, VALIDATE)
    calls = {r.va: r.target if r.op == "call" else r.a[4]
             for r in rows if r.op in ("call", "calli")}
    check(calls == {0x366B0FE: MUT, 0x366B189: FREE, 0x366B1E7: VALIDATE,
                    0x366B2E1: FREE, 0x366B2F8: FREE, 0x366B342: FREE,
                    0x366B34B: RESUME}, calls)
    caller, = x.decode_range(image, 0x2C03E05, 0x2C03E0B)
    check(caller.op == "calli" and caller.a[4] == 0x64E6A58, "caller")
    for slot, addr in [(0x64E6A58, START), (FREE, 0x635DE30), (LOWER, 0x141CC40)]:
        check(image.relative()[slot] == addr, hex(slot))
        image.exact_fde(addr)
    rel = subprocess.check_output(["readelf", "-rW", x.BINARY], text=True)
    for slot, kind, symbol in [(BCMP, "GLOB_DAT", "bcmp@GLIBC_2.2.5"),
                               (0x64EE178, "JUMP_SLOT", "_Unwind_Resume@GCC_3.0")]:
        line, = [line for line in rel.splitlines() if line.startswith(f"{slot:016x} ")]
        check(kind in line and symbol in line, line)
    check(image.blob[image.offset(RESUME):image.offset(RESUME)+6] ==
          b"\xff\x25" + struct.pack("<i", 0x64EE178 - RESUME - 6), "resume PLT")

    def section(name):
        s = image.named[name]
        return image.blob[s["offset"]:s["offset"] + s["size"]], s["address"]

    _, fdes = lsda.walk_eh_frame(*section(".eh_frame"))
    fde, = [f for f in fdes if f["entry"] == START]
    table, base = section(".gcc_except_table")
    sites = lsda.decode_lsda(table, fde["lsda"]["value"], base)["call_sites"]
    pads = {}
    for c in sites:
        lo = START + c["start_offset"]
        if int(c["landing_pad"] or "0", 0):
            call, = [a for a in calls if lo <= a < lo + c["byte_length"]]
            pads[call] = START + int(c["landing_pad"], 0)
    check(pads == PADS, pads)
    print("0x2c03e05 -> [0x64e6a58] -> 0x366b0d0, 640 bytes")
    for call, dest in calls.items():
        print(f"{call:#x} -> {dest:#x} pad {pads.get(call, 0):#x}")
    return {r.va for r in rows}


class Resumed(Exception):
    pass


class Rename(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = {VALIDATE, GET, MUT}
        self.calls = {RESUME: self.resume}
        for slot, hook in [(LOWER, self.lower), (FREE, self.free), (BCMP, self.bcmp)]:
            dest = image.relative().get(slot, 0xDEADBC)
            self.memory.statics[slot] = dest
            self.slots[dest] = hook

    def step(self, row):
        if row.va == self.inject:
            # Simulate return from the unwinder into this live caller frame.
            self.regs[x.RAX] = EXCEPTION
            return PADS[row.va]
        return super().step(row)

    def resume(self, m):
        check(m.regs[x.RDI] == EXCEPTION, "resume argument")
        raise Resumed

    def free(self, m):
        ptr, capacity, flags = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        check(flags == 0 and capacity > 0, "bad sized free")
        if ptr >= TEMP:
            check(self.temps.pop(ptr, None) == capacity, "temporary release")
        else:
            self.drops.append((ptr, capacity))

    def lower(self, m):
        out, data, n = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        raw = m.memory.bytes_at(data, n).decode().lower().encode()
        ptr = self.next_temp
        self.next_temp += 64
        self.temps[ptr] = len(raw)
        m.memory.put_bytes(ptr, raw)
        m.memory.put_bytes(out, struct.pack("<QQQ", len(raw), ptr, len(raw)))
        m.regs[x.RAX] = out

    def bcmp(self, m):
        a, b, n = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        m.regs[x.RAX] = int(m.memory.bytes_at(a, n) != m.memory.bytes_at(b, n))

    def case(self, name, layout, label, inject=None):
        self.inject = inject
        self.temps, self.next_temp, self.drops = {}, TEMP, []
        mem = self.memory
        mem.reset(0x2000)
        mem.put_bytes(MASTER, OWNER)
        mem.put_bytes(TRACKER, struct.pack("<QQQ", 1, ENTRIES, int(layout != "missing")))
        owner = OWNER if layout != "other" else OWNER[:-1] + b"\xff"
        keys = [bytes([n]) * 20 for n in (71, 72, 73)]
        if layout == "empty":
            keys = []
        elif layout.startswith("flip"):
            key = bytearray(CHILD)
            key[int(layout[4:])] ^= 1
            keys[1] = bytes(key)
        elif layout == "twice":
            keys[0] = keys[2] = CHILD
        elif layout != "miss":
            keys[-1] = CHILD
        mem.put_bytes(ENTRIES, struct.pack("<QQQ", 3, ROWS, len(keys)))
        mem.put_bytes(ENTRIES + 32, owner)
        for i, key in enumerate(keys):
            text = LABELS[i].encode()
            ptr = OLD + 64 * i
            mem.put_bytes(ptr, text)
            mem.put_bytes(ROWS + 64*i, struct.pack("<QQQ", 20+i, ptr, len(text)) + key + owner)
        before = mem.bytes_at(ROWS, 192)
        raw = b"" if label is None else label.encode()
        cap = NONE if label is None else (len(raw) + 11 if raw else 0)
        mem.write(ACTION, 8, cap)
        if label is not None:
            mem.put_bytes(INPUT, raw)
            mem.put_bytes(ACTION, struct.pack("<QQQ", cap, INPUT if cap else 1, len(raw)))
        mem.put_bytes(ACTION+24, CHILD)
        try:
            result = self.run(START, {x.RDI: OUT, x.RSI: TRACKER, x.RDX: MASTER, x.RCX: ACTION})
            check(result == OUT and inject is None, name)
            tag = mem.read(OUT, 2)
        except Resumed:
            check(inject is not None, name)
            tag = 0
        check(not self.temps, name + " leaked lowercase")
        after = mem.bytes_at(ROWS, 192)
        changed = [i for i in range(3) if before[i*64:i*64+64] != after[i*64:i*64+64]]
        index = changed[0] if changed else -1
        expected = []
        if changed:
            off = 64 * index
            check(tag == 0x1A2 and label is not None and
                  after == before[:off] + mem.bytes_at(ACTION, 24) + before[off+24:], name + " move")
            expected = [(OLD + off, 20 + index)]
        elif cap not in (0, NONE):
            expected = [(INPUT, cap)]
        check(self.drops == expected, (name, self.drops, expected))
        if tag == 0xEB:
            check(mem.bytes_at(OUT+2, 40) == OWNER + CHILD, name + " miss payload")
        if inject:
            print(f"{name} -> resume, input releases {len(expected)}")
            return
        present = layout not in ("missing", "other")
        children = ",".join(k.hex() for k in keys) if present else "-"
        return f"{name}\t{children}\t{'-' if label is None else label}\t{tag:x}\t{index}"


def cases():
    for layout in ("missing", "other", "empty", "miss", "last", "twice"):
        for n, label in enumerate([None, "", "fresh", "ALPHA", "six", "β"*8,
                                   "β"*8+"a", "a"*100, "a"*101]):
            yield f"{layout}-{n}", layout, label
    for i in range(20):
        yield f"byte-{i}", f"flip{i}", "new"


def derive(image):
    body = bindings(image)
    rig = Rename(image)
    lines = [rig.case(*args) for args in cases()]
    for addr, label in [(0x366B0FE, None), (0x366B0FE, "new"),
                        (0x366B1E7, ""), (0x366B1E7, "new")]:
        rig.case(f"unwind-{addr:x}-{label!r}", "last", label, addr)
    missed = sorted(body - rig.seen)
    check(len(body) == 157 and len(missed) == 13, "rename coverage drift")
    print(len(lines), "rows. Unreached rename instructions:", [hex(a) for a in missed])
    return "\n".join(lines) + "\n"


def controls(image, table):
    # Each changed operand must alter the indicated case or violate an ownership check.
    baseline = {line.split("\t")[0]: line for line in table.splitlines()}
    samples = {args[0]: args for args in cases()}
    for name, addr, old, new in [
        ("last-7", 0x366B1A9, 100, 99),      # outer bound
        ("last-2", 0x366B175, 101, 5),       # second bound
        ("last-2", 0x366B301, 0xA8, 0xB0),   # moved capacity
        ("last-2", 0x366B305, 0xB0, 0xB8),   # moved pointer
        ("last-2", 0x366B309, 0xB8, 0xB0),   # moved length
        ("last-2", 0x366B2EC, 0xA8, 0xB8),   # old length instead of capacity
        ("last-3", 0x366B4BE, 0xE6, 0xE7),   # duplicate
        ("missing-2", 0x366B233, 0, 1),      # no master
        ("byte-19", 0x366B277, 0, 1),        # scan exhausted
        ("last-0", 0x366B30E, 0xA2, 0xA3),   # success
    ]:
        check(image.blob[image.offset(addr)] == old, hex(addr))
        try:
            changed = Rename(image, {addr: new}).case(*samples[name]) != baseline[name]
        except ValueError as err:
            changed = True
            print(f"{name} {addr:#x} rejected: {err}")
        else:
            print(f"{name} {addr:#x} changed result: {changed}")
        check(changed, "surviving control " + hex(addr))

    # Invert the niche check at the lookup pad and the capacity check shared
    # by both pads. Each mutation skips the incoming string's required free.
    for call, addr, opcode in [(0x366B0FE, 0x366B332, 0x70), (0x366B1E7, 0x366B337, 0x74)]:
        check(image.blob[image.offset(addr)] == opcode, hex(addr))
        try:
            Rename(image, {addr: opcode ^ 1}).case("cleanup", "last", "new", call)
        except ValueError as err:
            check(err.args == (("cleanup", [], [(INPUT, 14)]),), err)
            print(f"{addr:#x} rejected missing input release")
        else:
            raise ValueError("surviving cleanup control " + hex(addr))


def replay():
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--release",
           "--manifest-path", "src/vaults/Cargo.toml", "--test", "rename_115"]
    print(" ".join(cmd), "(two fresh target directories)")
    for _ in range(2):
        with tempfile.TemporaryDirectory() as dest:
            subprocess.run(cmd + ["--target-dir", dest], cwd=ROOT, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="refresh the target vectors")
    opts = parser.parse_args()
    print(HERE.name, SHA)
    node = x.load_image(expected=SHA)
    table = derive(node)
    controls(node, table)
    vectors = TESTS / "rename_115.tsv"
    if opts.write:
        vectors.write_text(table)
    check(table == vectors.read_text(), "stale vectors")
    print("vector sha256", hashlib.sha256(table.encode()).hexdigest())
    replay()
