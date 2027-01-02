#!/usr/bin/env python3
"""Static cleanup-only interpretation. No node execution and no instruction patches."""
from collections import Counter
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "RE-009-i3910-open-pair"
sys.path.insert(0, str(OLD))
import verify as base
import compare
from verify import HEIGHT, TX, SHA256, KEY, MAX, x

VECS = 0x57D8780
RESUME = 0x63F0A50
EXCEPTION = 0x1234A011B882739E


def pads(record):
    """Resolve call-site actions from the last byte of each encoded call."""
    native = "start" in record
    address = int(record["start"], 16) if native else base.Compiled.BASE
    data = bytes.fromhex(record["body_hex"])
    if native:
        roles = {int(va, 16): name for va, name, *_ in record["calls_and_rip"]}
    else:
        roles = {address + off + 4: name for off, name, *_ in record["fields"]}
    instructions = compare.decode(data, address)
    starts = {ins.address for ins in instructions}
    found = {}
    for ins in instructions:
        if ins.mnemonic != "call":
            continue
        end = ins.address + ins.size
        covering = [lp for start, length, lp, action in record["call_sites"]
                    if start <= end - 1 - address < start + length]
        if not covering or covering == [0]:
            continue
        lp, = covering
        assert address + lp in starts
        label = roles[ins.address if native else end]
        found[ins.address] = (label, address + lp)
    expected = Counter({"entry": 1, "handle_error": 3, "concat": 2, "Utc::now": 1,
                        "journal": 1, "io_drop": 1})
    expected["write_uint" if any(tag == "write_uint" for tag, _ in found.values()) else "pair"] = 2
    assert Counter(label for label, _ in found.values()) == expected
    return address, found


def frame_rows(record):
    # Only the four opcodes plus padding in the two store FDE programs.
    # Both use the SysV CIE convention of code alignment 1 and data alignment -8.
    data = bytes.fromhex(record["fde_hex"])
    assert data[16] == 4 and int.from_bytes(data[12:16], "little") == record["length"]
    raw = iter(data[21:])
    delta, pc = 8, 0
    slots = {}
    rows = {}

    def uleb():
        n = shift = 0
        while True:
            byte = next(raw)
            n |= (byte & 127) << shift
            if not byte & 128:
                return n
            shift += 7

    for op in raw:
        if op == 0:
            continue
        if op == 3:
            pc += next(raw) + (next(raw) << 8)
        elif op == 14:
            delta = uleb()
        elif op >> 6 == 1:
            pc += op & 63
        elif op >> 6 == 2:
            # DWARF RBP is 6. RBX and R12-R15 use the interpreter's ordinals.
            reg = op & 63
            assert reg in (3, 6, 12, 13, 14, 15)
            slots[x.RBP if reg == 6 else reg] = -8 * uleb()
        else:
            raise AssertionError(hex(op))
        assert pc < record["length"]
        rows[pc] = (delta, slots.copy())
    return rows


class Rejected(Exception):
    pass


class Resumed(Exception):
    pass


class Fault:
    def step(self, row):
        sim = self.run_info
        if row.va == sim.start:
            sim.top = self.regs[x.RSP]
            sim.saved = {reg: self.regs[reg] for reg in x.CALLEE_SAVED}
        if not sim.unwind and row.va in sim.pads:
            role, lp = sim.pads[row.va]
            if role == sim.role:
                sim.index -= 1
                if not sim.index:
                    assert row.op in ("call", "calli")
                    sim.frame(row.va, self.regs[x.RSP])
                    sim.frame(lp, self.regs[x.RSP])
                    sim.inject(self)
                    sim.call = row.va
                    sim.landing = lp
                    self.calls[RESUME] = sim.resume
                    # The unwinder restores the call frame and callee-save registers,
                    # delivering the exception object and cleanup selector.
                    self.stub(lambda m: None)
                    self.regs[x.RAX] = EXCEPTION ^ (sim.mutation == "token")
                    self.regs[x.RDX] = 0
                    return sim.empty_lp if sim.mutation == "bypass" else lp
        return super().step(row)


class Target(Fault, base.Observed):
    pass


class Object(Fault, base.Compiled):
    def bind(self, entry, record):
        super().bind(entry, record)
        for off, label, _, kind, _ in record["fields"]:
            if label in ("vecs_drop", "_Unwind_Resume"):
                assert kind == 4
                self.direct[self.BASE + off + 4] = VECS if label == "vecs_drop" else RESUME


class Cleanup(base.Runner):
    def __init__(self, image, entry, record):
        self.start, self.pads = pads(record)
        native = self.start == entry
        super().__init__(image, cls=Target if native else Object)
        if not native:
            self.m.bind(entry, record)
        self.m.real.add(VECS)
        self.function = entry
        self.frames = frame_rows(record)
        self.empty_lp, = [lp for name, lp in self.pads.values() if name == "entry"]

    def frame(self, pc, stack):
        row = max(i for i in self.frames if i <= pc - self.start)
        delta, slots = self.frames[row]
        cfa = stack + delta
        assert cfa == self.top + 8 and slots.keys() == self.saved.keys()
        assert self.mem.read(cfa - 8, 8) == x.RETURN_SENTINEL
        for reg, offset in slots.items():
            assert self.mem.read(cfa + offset, 8) == self.saved[reg]

    def malloc(self, machine):
        if self.oom and self.oom == machine.regs[x.RDI]:
            machine.regs[x.RAX] = 0
            return
        super().malloc(machine)

    def sdallocx(self, machine):
        if self.unwind:
            self.releases.append((self.pc, machine.regs[x.RSI]))
        if self.live.get(machine.regs[x.RDI]) != machine.regs[x.RSI]:
            raise Rejected("size")
        super().sdallocx(machine)

    def destroy(self, machine):
        if machine.regs[x.RDI] != base.BATCH:
            raise Rejected("batch")
        super().destroy(machine)

    def resume(self, machine):
        self.frame(self.pc, machine.regs[x.RSP] + 8)
        if machine.regs[x.RDI] != EXCEPTION:
            raise Rejected("token")
        if self.live:
            raise Rejected("bypass")
        assert self.unwind
        assert self.events.count("D") == 1 and self.events[-1] == "D"
        raise Resumed

    def inject(self, machine):
        if self.role == "handle_error":
            assert machine.regs[x.RDI] == (8 if self.oom == 8 else 1)
            assert machine.regs[x.RSI] == self.oom
        if self.role in ("write_uint", "pair"):
            ser = machine.regs[x.RSI if self.function == HEIGHT else x.RDX]
            assert self.mem.read(ser + 8, 4) == (0x1000400 if self.mode == 23 else 0x400)
            desc = self.mem.read(ser, 8)
            assert [self.mem.read(desc + i, 8) for i in (0, 8, 16)] == [0, 1, 0]
            # Exercise the nonempty buffer arm as a distinct synthetic callee
            # outcome. The unmodified call has not run in this experiment.
            if self.partial:
                buf = self.alloc(self.partial)
                self.mem.put_bytes(buf, b"abc")
                self.words(desc, self.partial - (self.mutation == "size"), buf, 3)
        self.unwind = True

    def simulate(self, sample, mutation=None):
        name, self.role, self.index, self.mode, prefix, self.oom, self.partial, fault, expected = sample
        self.unwind = False
        self.mutation = mutation
        self.releases = []
        state = "fixed" if self.role == "entry" else "off"
        case = (self.function, self.mode, state, 0, 1, MAX, 128, prefix, fault, 0)
        try:
            self.run(case)
        except Resumed:
            pass
        else:
            raise AssertionError(f"no resume at {name}")
        assert [n for _, n in self.releases] == expected, (name, self.releases, expected)
        assert self.events[0] == "C" and "P" not in self.events and "W" not in self.events
        assert (VECS in self.m.seen) == (self.role == "concat")
        return (self.call, self.landing, self.releases, "".join(self.events), self.heap_events)


def scenarios(entry):
    kind, prefix, encode = (22, b"En", "write_uint") if entry == HEIGHT else (21, b"Et", "pair")
    yield "entry", "entry", 1, kind, prefix, 0, 0, "ok", []
    yield "value-oom", "handle_error", 1, kind, prefix, 8, 0, "ok", []
    yield "prefix-oom", "handle_error", 1, kind, prefix, 2, 0, "ok", [8]
    for p in [b"", prefix, b"\0\x80\xff"]:
        n = len(p)
        first = ([n] if n else []) + [32, 8]
        full = [32 + n, 8]
        yield f"hash-oom-{n}", "handle_error", 1, kind, p, 32, 0, "ok", first[:-2] + [8]
        yield f"concat1-{n}", "concat", 1, kind, p, 0, 0, "ok", first
        yield f"concat2-{n}", "concat", 2, kind, p, 0, 0, "ok", full
        for label in ("Utc::now", "journal"):
            yield f"{label}-{n}", label, 1, kind, p, 0, 0, "ok", full
        for mode in (kind, 23):
            for cap in [0, 16]:
                before = [cap] if cap else []
                yield f"encode-{mode}-{cap}-{n}", encode, 1, mode, p, 0, cap, "ok", before + full
            for stage in ["first", "grow"]:
                yield f"io-{mode}-{stage}-{n}", "io_drop", 1, mode, p, 0, 0, stage, full


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("out", type=Path)
    parser.add_argument("--objects", type=Path)
    args = parser.parse_args()
    report = json.loads((OLD / "records.json").read_text())
    assert report["target_sha256"] == compare.SHA == SHA256
    image = x.load_image(expected=SHA256)
    base.check(image)
    assert image.exact_fde(VECS) == (VECS, VECS + 48)
    from place import objects
    extra = objects(args.objects) if args.objects else {}
    rows = ["function\tscenario\tbody\tcall\tlanding\tevents\tfree_pc_size"]
    tests = 0
    negatives = Counter()
    for pair in report["stores"]:
        entry = int(pair["target"]["start"], 16)
        assert pair["target"] == json.loads(json.dumps(compare.native(entry)))
        suite = {"target": pair["target"], "old": pair["rust"]}
        if extra:
            suite["new"] = extra[entry]
        expected = {}
        for label, record in suite.items():
            probe = Cleanup(image, entry, record)
            covered = set()
            locations = set()
            for sample in scenarios(entry):
                name = sample[0]
                try:
                    call, lp, releases, events, heap = probe.simulate(sample)
                except Exception:
                    print(hex(entry), label, name, probe.events, probe.live)
                    raise
                covered.add(call)
                locations.update(addr for addr, _ in releases)
                if label == "target":
                    expected[name] = (events, heap)
                else:
                    assert expected[name] == (events, heap)
                def site(va):
                    if label == "target" or VECS <= va < VECS + 48:
                        return hex(va)
                    return f"+{va-probe.start:#x}"
                free = ",".join(f"{site(va)}={size}" for va, size in releases) or "-"
                rows.append("\t".join([hex(entry), name, label, site(call), site(lp), events, free]))
                tests += 1
                for fault in ["bypass", "token", "size"]:
                    if fault == "bypass" and not sample[-1]:
                        continue
                    if fault == "size" and not sample[6]:
                        continue
                    try:
                        probe.simulate(sample, fault)
                    except Rejected as e:
                        assert str(e) == fault or (fault == "bypass" and str(e) == "batch")
                        negatives[str(e)] += 1
                    else:
                        raise AssertionError(f"accepted {fault} at {name}")
            assert covered == probe.pads.keys(), (covered, probe.pads)
            print(f"{entry:#x} {label} {len(expected)} cases, {len(covered)} calls, "
                  f"{len(locations)} reached sized frees")
    data = "\n".join(rows) + "\n"
    (args.out / "unwind.tsv").write_text(data)
    print("rejected", dict(negatives))
    print(f"synthetic cleanup runs {tests}, sha256 {base.digest(data)}")


if __name__ == "__main__":
    main()
