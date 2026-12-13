"""Compare #115 stake collectors, their exception records and cleanup behavior."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/cleanup"
PROBE = (HERE / "collector.rs").relative_to(ROOT)
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sys.path.insert(0, str(ROOT / "tools"))
from abci_post_root115 import parse_lsda
from byte_progress import compare, digest, require
import x86_115 as x

spec = importlib.util.spec_from_file_location(
    "stake_collector", HERE.parent / "RE-010-node115-exchange-stake-collector/verify.py")
previous = importlib.util.module_from_spec(spec)
spec.loader.exec_module(previous)
c = previous.c
require(TARGET == previous.TARGET == c.TARGET, "target digest")
blob, rel32 = c.blob, c.rel32
FLAGS = ["--edition=2021", "--crate-type=lib", "--emit=obj", "-Crelocation-model=pie",
         "-Ccodegen-units=1", "-Copt-level=3", "-Coverflow-checks=yes"]

# Cursor, reserve, grow, source location, direct call sites.
ENTRIES = {
    0x235a050: (0x294ceb0, 0x231e050, 0x231dc90, 0x643a778, [0x2bebe8f, 0x2c596ff, 0x2c69863]),
    0x5b7a610: (0x543ffc0, 0x5963a10, 0x5963650, 0x64a0de0, [0x54c39cf, 0x55cf7d5, 0x55f5393]),
    0x5b9c890: (0x543ef80, 0x5963a10, 0x5963650, 0x64a0de0, [0x54c53ef, 0x55cfc35, 0x55f576e]),
}
ALLOC, FAILED, FREE, ADD, SUB, REALLOC = 0x64df480, 0x64df498, 0x64df4a0, 0x64df520, 0x64df848, 0x64df588
SLOTS = {ALLOC: 0x6355830, FAILED: 0x141e264, FREE: 0x635de30, ADD: 0x1681da0,
         SUB: 0x1681e40, REALLOC: 0x635a7a0}
EXTENT = 542


def compile_probe(run):
    path = WORK / f"collector-{run}.o"
    subprocess.run(["rustc", "+1.95.0", *FLAGS, PROBE, "-o", path], cwd=ROOT, check=True)
    data = path.read_bytes()
    (symbol, body), = [(names[0], code) for names, code, _ in c.object_functions(data)
                       if any("9collector7collect17h" in name for name in names)]
    obj = c.Object(data)
    require(body == obj.parts[".text."+symbol] and len(body) == EXTENT, "Rust function extent")
    return body, obj, symbol


def source_location(obj, section):
    n, line, column = struct.unpack_from("<QII", obj.parts[section], 8)
    (off, kind, add, _, target, val), = obj.refs(section)
    path = str(PROBE).encode()
    require((off, kind, n) == (0, 1, len(path)), "location pointer")
    require(obj.parts[target][val+add:val+add+n] == path, "location file")
    text = (ROOT/PROBE).read_text().splitlines()[line-1]
    require(text[column-1:].startswith("remaining()"), "hint caller")
    return [str(PROBE), line, column]


def operands(start, obj, symbol, target):
    cursor, reserve, _, loc, _ = ENTRIES[start]
    expected = [(0x21, 4, cursor, "step"), (0x78, 9, ALLOC, "allocate"),
                (0xf7, 4, reserve, "reserve"), (0x119, 4, cursor, "step"),
                (0x169, 2, loc, "location"), (0x16f, 9, SUB, "panic_const_sub_overflow"),
                (0x1ba, 2, loc, "location"), (0x1c0, 9, ADD, "panic_const_add_overflow"),
                (0x1d2, 9, FAILED, "failed"), (0x1d9, 2, loc, "location"),
                (0x1df, 9, ADD, "panic_const_add_overflow"), (0x1e6, 2, loc, "location"),
                (0x1ec, 9, SUB, "panic_const_sub_overflow"), (0x212, 9, FREE, "release"),
                (0x21a, 4, c.RESUME, "_Unwind_Resume")]
    masks, bindings = [], []
    for ref, want in zip(obj.refs(".text."+symbol), expected, strict=True):
        off, kind, add, name, section, value = ref
        at, typ, address, role = want
        require((off, kind, add, value) == (at, typ, -4, 0), "relocation field")
        opcode = {2: b"\x48\x8d\x3d", 4: b"\xe8", 9: b"\xff\x15"}[kind]
        require(target[off-len(opcode):off] == opcode, "opcode")
        require(rel32(target, start, off) == address, "destination")
        row = dict(role=role, offset=off, target=hex(address))
        if kind == 2:
            row.update(probe=source_location(obj, section),
                       native=["l1/src/exchange/stake_requirement.rs", 5, 62])
        elif role in ("step", "reserve"):
            require(f"9collector{len(role)}{role}17h" in name and section == ".text."+name, "local call")
            (helper,), link = list(obj.refs(section)), {"step": "advance", "reserve": "do_reserve"}[role]
            require(helper[:4] == (2, 9, -4, link), "helper contract")
            row.update(contract=link, helper_identity=False)
        else:
            require(name.endswith(role) if role.startswith("panic_") else name == role, "import")
            if kind == 9:
                row["indirect_target"] = hex(SLOTS[address])
        masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
        bindings.append(row)
    return masks, bindings


def object_tables(obj, symbol):
    # Follow the two PC32 references in the same FDE. Exclude alignment
    # padding beyond the declared end of the call-site table.
    text, table = ".text."+symbol, ".gcc_except_table."+symbol
    refs = list(obj.refs(".eh_frame"))
    (p,) = [off for off, kind, add, _, section, val in refs
            if (kind, add, section, val) == (2, 0, text, 0)]
    require([(off, kind, add, val) for off, kind, add, _, section, val in refs
             if section == table] == [(p+9, 2, 0, 0)], "FDE to LSDA")
    frame = obj.parts[".eh_frame"]
    length = struct.unpack_from("<I", frame, p-8)[0]
    require(struct.unpack_from("<IB", frame, p+4) == (EXTENT, 4), "source FDE")
    instructions = frame[p+13:p-4+length]
    data = obj.parts[table]
    require(data[:3] == b"\xff\xff\x01" and data[3] < 128, "source LSDA encoding")
    end = 4+data[3]
    require(len(data) >= end and not any(data[end:]), "source LSDA padding")
    return instructions, data[:end]


def call_sites(data, start):
    sections = [dict(name=".gcc_except_table", type=1, address=1, offset=0, size=len(data))]
    rows = parse_lsda(data, sections, dict(lsda=1, start=start, end=start+EXTENT))
    result = [(r["start"]-start, r["end"]-start, r["landing"]-start if r["landing"] else 0, r["action"])
              for r in rows]
    require(result == [(0, 0xe0, 0, 0), (0xe0, 0x11d, 0x1f5, 0),
                       (0x166, 0x1c4, 0x1f0, 0), (0x1c4, 0x21e, 0, 0)], "cleanup rows")
    return result


def unwind(image, fde, tables):
    start, address = fde["start"], fde["lsda"]
    rows = parse_lsda(image.blob, image.sections, fde)
    last = rows[-1]
    size = last["record_offset"] + len(last["raw"]) - image.offset(address)
    raw = blob(image, address, size)
    length = struct.unpack("<I", blob(image, fde["fde"], 4))[0]
    # The four-byte, signed PC-relative LSDA pointer belongs to the
    # augmentation. The CFI follows it, as in the relocatable object.
    ref = fde["fde"]+17
    require(blob(image, ref-1, 1) == b"\x04" and
            ref+struct.unpack("<i", blob(image, ref, 4))[0] == address, "FDE LSDA reference")
    instructions = blob(image, ref+4, length+4-21)
    require((instructions, raw) == tables, "unwind instruction or call-site drift")
    return dict(fde=hex(fde["fde"]), lsda=hex(address), cfi_instructions=instructions.hex(),
                call_site_table=raw.hex(), rows=call_sites(raw, start))


def anchors(image):
    previous.anchors(image)
    require(all(image.relative()[a] == d for a, d in SLOTS.items()), "GOT slots")
    require(rel32(blob(image, 0x1681e47, 7), 0x1681e47, 3) == 0x46eb80 and
            blob(image, 0x46eb80, 33) == b"attempt to subtract with overflow", "subtraction")
    helpers = {}
    for start, (cursor, reserve, grow, loc, calls) in ENTRIES.items():
        require(c.ENTRIES[cursor][2] == start, "cursor binding")
        require(image.location(loc, image.relative()) == ("l1/src/exchange/stake_requirement.rs", 5, 62),
                "native location")
        for call in calls:
            lower, upper = image.fde(call)
            require(lower < call and call+5 < upper and blob(image, call, 1) == b"\xe8" and
                    rel32(blob(image, call, 5), call, 1) == start, "incoming edge")
        for at in (cursor, reserve, grow, SLOTS[FAILED], SLOTS[SUB]):
            _, end = image.exact_fde(at)
            helpers[hex(at)] = dict(end=hex(end), sha256=digest(blob(image, at, end-at)))
        require(rel32(blob(image, reserve+0x5f, 5), reserve+0x5f, 1) == grow, "reserve to grow")
    return helpers


class Stop(Exception):
    """Modeled exit across the caller boundary."""


CUR, SLOT, OUT, BUF = (x.HEAP_BASE+i for i in (0x80, 0x100, 0x200, 0x400))
EXCEPTION = 0x9b4a365bacf2d713


class Replay(x.Machine):
    """Run actual collector, reserve and grow instructions in the interpreter.

    Supply tags at the cursor boundary. A fifth product and malformed hint
    indices interrogate unreachable branches of the four-element caller.
    """
    def __init__(self, image, start, rows, patches=None):
        super().__init__(image, patches)
        self.start, self.rows = start, rows
        cursor, reserve, grow, self.location, _ = ENTRIES[start]
        self.real = {reserve, grow}
        self.calls = {cursor: Replay.advance, c.RESUME: Replay.resume}
        self.memory.statics.update(SLOTS)
        self.slots = {SLOTS[ALLOC]: Replay.allocate, SLOTS[FREE]: Replay.release,
                      SLOTS[REALLOC]: Replay.reallocate}

    def advance(self):
        pos, error = self.regs[x.RDI], self.regs[x.RDX]
        require(error == SLOT and pos == (self.frame+0x30 if self.count else CUR), "cursor copy")
        require(self.memory.read(pos+32, 8) == self.count, "cursor progress")
        if self.mode == "return" and self.count == self.n:
            self.regs[x.RAX] = self.tag
            if not self.tag:
                self.memory.write(SLOT, 2, 0xc5)
            return
        if self.mode == "hint" and self.count == self.n:
            self.memory.write(pos+32, 8, 2**64-1)
            self.memory.write(pos+40, 8, 1)
        else:
            self.memory.write(pos+32, 8, self.count+1)
        self.keep_rdx = True
        self.regs[x.RAX], self.regs[x.RDX] = 1, self.values[self.count]
        self.count += 1

    def allocate(self):
        require(self.regs[x.RDI] == 32 and self.capacity == 0, "initial allocation")
        if self.mode == "null":
            self.regs[x.RAX] = 0
            return
        self.regs[x.RAX], self.ptr, self.capacity = BUF, BUF, 4

    def reallocate(self):
        old, size = self.regs[x.RDI], self.regs[x.RSI]
        require(old == self.ptr and size == self.capacity*16, "growth request")
        if self.mode == "null_growth" and self.count == self.n+1:
            self.regs[x.RAX] = 0
            return
        self.ptr += 0x200
        self.memory.copy(self.ptr, old, self.capacity*8)
        self.capacity *= 2
        self.regs[x.RAX] = self.ptr

    def release(self):
        self.released.append(tuple(self.regs[i] for i in (x.RDI, x.RSI, x.RDX)))

    def resume(self):
        require(self.regs[x.RDI] == EXCEPTION, "exception argument")
        raise Stop("resume")

    def unwind_at(self, row):
        off = row.next-1-self.start
        (self.pad,) = [landing for lo, hi, landing, _ in self.rows if lo <= off < hi]
        self.fault = row.va-self.start
        if not self.pad:
            raise Stop("propagate")
        # Model the personality transfer at the collector's stack depth.
        for i in (*x.VOLATILE, x.RDX):
            self.regs[i] = x.POISON
        self.regs[x.RAX] = EXCEPTION
        return self.start+self.pad

    def step(self, row):
        off = row.va-self.start
        if off in (0x20, 0x118):
            if off == 0x20:
                self.frame = self.regs[x.RSP]
            if self.mode == "step" and self.count == self.n:
                return self.unwind_at(row)
        if off == 0xf6:
            args = tuple(self.regs[i] for i in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8))
            require(args == (self.frame+16, self.capacity, 1, 8, 8), "reserve arguments")
            if self.count == self.n+1 and self.mode in ("reserve", "cleared"):
                if self.mode == "cleared":
                    # Probe the capacity test with an already cleared buffer.
                    self.memory.write(self.frame+16, 8, 0)
                return self.unwind_at(row)
        if row.op == "calli":
            target = self.get(row.a, 8)
            if target == SLOTS[ADD]:
                require(self.mode == "hint" and self.regs[x.RDI] == self.location, "hint panic")
                return self.unwind_at(row)
            if target == SLOTS[FAILED]:
                require(self.mode in ("null", "null_growth"), "unexpected allocation failure")
                size = self.regs[x.RSI]
                require((self.regs[x.RDI], size) == (8, 32 if self.mode == "null" else self.n*16),
                        "failure layout")
                raise Stop("allocation failure")
        return super().step(row)

    def check(self, mode, n, tag=2):
        self.memory.reset(0x1400)
        self.memory.write(SLOT, 2, 0x1a2)
        self.memory.put_bytes(CUR, struct.pack("<7Q", 0, 0, 0, 0, 0, 0, SLOT))
        self.mode, self.n, self.tag = mode, n, tag
        self.values = [(0x953cb4fdfef15a7b * i) % 2**64 for i in range(n+1)]
        self.count, self.capacity, self.ptr = 0, 0, 8
        self.released, self.fault, self.pad = [], None, None
        try:
            dest = self.run(self.start, {x.RDI: OUT, x.RSI: CUR})
        except Stop as stop:
            result = str(stop)
        else:
            result = "return"
            cap, ptr, size = struct.unpack("<3Q", self.memory.bytes_at(OUT, 24))
            require(dest == OUT and (cap, ptr, size) == (self.capacity, self.ptr, n), "returned layout")
            require(self.memory.read(SLOT, 2) == (0x1a2 if tag else 0xc5), "slot status")
        expect_cap = 0 if not n else max(4, 1 << (n-1).bit_length())
        require(self.capacity == expect_cap, "capacity")
        require(all(self.memory.read(self.ptr+i*8, 8) == v for i, v in enumerate(self.values[:n])),
                "retained prefix")
        fault = {"step": 0x118 if n else 0x20, "hint": 0x1be if n else 0x1dd,
                 "reserve": 0xf6, "cleared": 0xf6}.get(mode)
        pad = (0x1f0 if mode == "hint" else 0x1f5) if n else 0
        if fault is None:
            expected = "return" if mode == "return" else "allocation failure"
            pad = None
        else:
            expected = "resume" if pad else "propagate"
        require((result, self.fault, self.pad) == (expected, fault, pad), "exception route")
        freed = [(self.ptr, expect_cap*8, 0)] if pad and mode != "cleared" else []
        require(self.released == freed, "release arguments or count")
        return dict(mode=mode, prefix=n, terminal=tag if mode == "return" else None,
                    result=result, fault=fault, pad=pad, released=self.released)


def replay(image, start, rows):
    machine = Replay(image, start, rows)
    cases = [(kind, i, tag) for i in range(18) for kind, tag in (("return", 0), ("return", 2), ("step", 2))]
    cases += [("hint", 0), ("null", 0)]
    cases += [(kind, i) for i in (4, 8, 16) for kind in ("hint", "reserve", "cleared", "null_growth")]
    events = [machine.check(*case) for case in cases]
    failures = {}
    for index, old, new, kind, i, reason in [
        (0x1fc, 0x10, 0x20, "step", 2, "release arguments or count"),
        (0x200, 0x74, 0x75, "cleared", 4, "release arguments or count"),
        (0x206, 0x18, 0x20, "reserve", 4, "release arguments or count"),
        (0x20a, 0x03, 0x02, "hint", 8, "release arguments or count"),
        (0x218, 0xdf, 0xd7, "step", 3, "exception argument"),
    ]:
        require(blob(image, start+index, 1)[0] == old, "control operand")
        try:
            Replay(image, start, rows, {start+index: new}).check(kind, i)
        except ValueError as error:
            require(str(error) == reason, "unrelated rejection")
            failures[hex(index)] = [old, new, kind, i, reason]
        else:
            raise ValueError("undetected cleanup change")
    return events, failures


def check_object(start, built, target):
    body, obj, symbol = built
    masks, bindings = operands(start, obj, symbol, target)
    comparison = compare(body, target, masks)
    require(comparison["relocation_qualified"], "instruction")
    return dict(start=start, end=start+len(body), source_offset=0, source_body_sha256=digest(body),
                target_body_sha256=digest(target), target_hex=target.hex(), comparison=comparison,
                bindings=bindings, relocations=masks, calls=[hex(a) for a in ENTRIES[start][4]])


def controls(start, built, target, record, raw):
    checks = {}
    fields = [m["offset"] for m in record["relocations"]]
    for off in [0x26, 0x29, 0x44, 0x58, 0x77, 0xf6, 0x11e, 0x120, 0x12b, 0x175,
                0x18e, 0x1b6, 0x1f4, 0x201, 0x20a, 0x218, *fields]:
        changed = bytearray(target)
        changed[off] ^= 1
        try:
            check_object(start, built, changed)
        except ValueError as err:
            why = "destination" if off in fields else "opcode" if off in (0x77, 0xf6) else "instruction"
            require(str(err) == why, f"unexpected rejection {err}")
            checks[hex(off)] = why
        else:
            raise ValueError("unnoticed instruction mutation")
    for off in (2, 3, 11, 12, 18, 20):
        changed = bytearray(raw)
        changed[off] ^= 1
        try:
            call_sites(bytes(changed), start)
        except ValueError as err:
            checks[f"lsda+{off:#x}"] = str(err)
        else:
            raise ValueError("unnoticed LSDA mutation")
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    image = x.load_image(expected=TARGET)
    print("node #115", digest(image.blob), flush=True)
    helpers = anchors(image)
    _, all_fdes = x.eh_frame_records(image.blob, image.sections)
    fdes = [f for f in all_fdes if f["start"] in ENTRIES]
    require([f["start"] for f in fdes] == list(ENTRIES), "collector set")
    built, repeat = compile_probe(1), compile_probe(2)
    tables = object_tables(*built[1:])
    require(built[0] == repeat[0] and tables == object_tables(*repeat[1:]), "second build")
    print("rebuilt twice", len(built[0]), "bytes,", len(tables[0]), "CFI bytes,",
          len(tables[1]), "exception bytes", flush=True)
    records, trials = [], {}
    for fde in fdes:
        start, end = fde["start"], fde["end"]
        require(image.exact_fde(start) == (start, start+EXTENT) and end == start+EXTENT, "target extent")
        target = blob(image, start, EXTENT)
        record = check_object(start, built, target)
        require(record == check_object(start, repeat, target), "repeat bindings")
        checks = controls(start, built, target, record, tables[1])
        record["unwind"] = unwind(image, fde, tables)
        record["instructions"] = len(x.decode_range(image, start, end))
        events, failures = replay(image, start, record["unwind"]["rows"])
        trials[hex(start)] = dict(cases=events, mutations=checks, behavioral_controls=failures)
        records.append(record)
        result = record["comparison"]
        print(hex(start), "raw", result["raw_equal_bytes"], "/", len(target),
              "non-relocation", result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"],
              "bound", len(record["bindings"]), "operands, replayed", len(events),
              "cases, detected", len(checks), "static and", len(failures), "behavioral mutations", flush=True)
    outputs = {"rebuilt.hex": built[0].hex()+"\n"}
    for name, data in [("bindings.json", dict(flags=FLAGS, records=records, helpers=helpers,
                                               probe_sha256=digest((ROOT/PROBE).read_bytes()))),
                       ("replay.json", dict(trials=trials))]:
        outputs[name] = json.dumps(dict(node115_sha256=TARGET, **data), sort_keys=True, indent=2)+"\n"
    for name, value in outputs.items():
        if args.save:
            (HERE/name).write_text(value)
        require((HERE/name).read_text() == value, f"drift in {name}")


if __name__ == "__main__":
    main()
