"""RE-001 #3914. Interpret the rebuilt #115 pair and its closure together."""
import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import re
import struct

from inline import Inline
from outflow import cases, setup
from sequence import PAIR, Pair
from verify import HERE, SHA, cpu, require
import unwind_compare_115 as uw

PARENT, CHILD, DATA = 0x18000000, 0x18010000, 0x18020000
RECORD = HERE / "composed.json"
# Helper roles for the one-position route only. The three searches differ
# in their concrete types. Keep each monomorphization distinct.
DIRECT = {
    "health5apply": 0x5A0B300, "health6health": 0x5493080, "meta7rounded": 0x4217E60,
    "binary_search_by17h382d9895d3fc4636": 0x57F3BA0,
    "binary_search_by17h4b62f32be9179289": 0x57F7DA0,
    "binary_search_by17he1901df151397cd4": 0x4556410,
    "5clone17hd9c7bc19e49102db": 0x5853850,
    "5entry17h": 0x4DC8A10, "10or_default17h": 0x4DA7270, "6insert17h": 0x4DD2CA0,
}
GOT = {
    "11utilization": 0x64E7850, "12target_delta": 0x64E7848, "14overflow_event": 0x64E4EA8,
    "6accrue": 0x64E7828, "6equity": 0x64E7830, "7min_leg": 0x64E7840,
    "9direction": 0x64E7838, "__udivti3": 0x64DFAF8,
    "_rjem_sdallocx": 0x64DF4A0, "memcpy": 0x64DF508,
}


def extract(folder, settlement=False, quote=None):
    symbol = "10Settlement6settle" if settlement else "5State7preview"
    if quote is not None:
        symbol = "5State5quote"
    target = uw.load_target()
    records = {}
    for path in folder.glob("*hl_bole_l1*rcgu.o.rcgu.o"):
        obj = uw.Object(path.read_bytes())
        for names, sec, off, size in obj.functions():
            drop = quote is not None and any("58drop_in_place$LT$hl_bole_l1..bole..user_state..Applied$GT$" in name
                                             for name in names)
            if not drop and not any(symbol in name for name in names):
                continue
            tag = "drop" if drop else "parent" if "preview17" in names[0] else "child"
            require(tag not in records, "duplicate preview")
            raw, mask = obj.body(sec, off, size)
            if not drop:
                entry = quote or (0x2BB7270 if settlement else PAIR if tag == "parent" else Inline.entry)
                frame = obj.frame(sec, off)
                want = target.frame(entry)
                if tag == "parent":
                    require(all(frame[k] == want[k] for k in (*uw.FIELDS, "sites", "filters")),
                            "parent frame or call sites")
                print(tag, "LSDA sites, object and node", len(frame["sites"]), len(want["sites"]))
            fields, constants, table = [], {}, []
            for at, (kind, idx, add) in sorted(obj.relocations(sec).items()):
                if not off <= at < off + size:
                    continue
                name, _, section, offset, _ = obj.syms[idx]
                sym = re.sub(r"\.llvm\.\d+$", "", obj.text(name) or obj.section_name(section))
                fields.append([at - off, kind, add, sym])
                if sym.startswith(".LCPI"):
                    width = obj.sh[section][9]
                    require(width in (8, 16), "literal width")
                    constants[sym] = obj.section(section)[offset:offset + width].hex()
                if sym == ".rodata." + names[0]:
                    require(len(obj.section(section)) == 16 and offset == 0, "operation table")
                    for pos in range(0, 16, 4):
                        code, value = obj.place(obj.relocations(section)[pos])
                        require(code == sec, "operation target section")
                        dest = value - pos - off
                        if len(table) == 4:
                            require(table[pos // 4] == dest, "different table destinations")
                        else:
                            table.append(dest)
            require(mask == tuple((x, 4) for x, *_ in fields), "relocation masks")
            records[tag] = dict(symbol=names[0], raw=raw.hex(), fields=fields,
                                constants=constants, table=table)
    expected = {"child"} if settlement else {"child", "drop" if quote else "parent"}
    require(set(records) == expected, "compiled bodies")
    return records


class Data(cpu.Memory):
    def bytes_at(self, addr, count):
        if addr in self.constants:
            data = self.constants[addr]
            require(count <= len(data), "literal access beyond width")
            return data[:count]
        return super().bytes_at(addr, count)


class Observe(Pair):
    parent = PAIR

    def step(self, row):
        if row.va in (self.parent + 0x9F, self.parent + 0xAE):
            # Snapshot only initialized fields of the two captured values.
            m = self.memory
            env = self.operations[-1][0]
            user, pools = (m.read(env + i, 8) for i in (32, 40))
            if m.read(user, 8) == 2**63 + 1:
                account = m.bytes_at(user, 16)
            else:
                account = m.bytes_at(user, 56) + m.bytes_at(m.read(user + 8, 8), 40)
            length = m.read(pools + 24, 8)
            require(length <= 1, "reserve length")
            override = m.bytes_at(pools, 40)
            if length:
                override += m.bytes_at(m.read(pools + 8, 8), 184)
            self.states.append((account, override))
        return super().step(row)

    def trial(self, case, flags=1, present=True):
        self.states = []
        values = self.pair(case, flags, present)
        require(len(self.states) == 2, "both calls returned")
        return values, self.states, self.updates, self.allocations, self.alerts


class ProbeCode:
    def link(self, image, records, direct):
        memory = Data(image)
        memory.statics = self.memory.statics
        memory.constants = {}
        self.memory = memory
        self.raw = {}
        self.unresolved = []
        for tag in records:
            here = CHILD if tag == "child" else PARENT
            record = records[tag]
            data = bytearray.fromhex(record["raw"])
            for x, kind, add, sym in record["fields"]:
                require(add == -4 and kind in (2, 4, 9), "unexpected relocation")
                target = None
                if kind == 2:
                    if sym == ".rodata." + record["symbol"]:
                        target = DATA
                        for i, dest in enumerate(record["table"]):
                            memory.statics[DATA + i * 4] = (CHILD + dest - DATA) & 0xFFFFFFFF
                    elif sym.startswith(".LCPI"):
                        target = DATA + 0x100 + x * 32
                        memory.constants[target] = bytes.fromhex(record["constants"][sym])
                elif kind == 4 and sym == ".text." + records["child"]["symbol"]:
                    target = CHILD
                else:
                    roles = direct if kind == 4 else GOT
                    matches = [addr for key, addr in roles.items() if key in sym]
                    if matches:
                        target, = matches
                if target is None:
                    # Opaque Location pointers, cold drops and other unused paths.
                    # Reading through or calling an unresolved address must halt.
                    target = DATA + 0x100000 + 8 * len(self.unresolved)
                    self.unresolved.append(sym)
                struct.pack_into("<i", data, x, target + add - (here + x))
            self.raw[here] = bytes(data)

    def read_code(self, va, count):
        for here, data in self.raw.items():
            if here <= va < here + len(data):
                return data[va - here:va - here + count]
        return super().read_code(va, count)

class Linked(ProbeCode, Observe):
    parent = PARENT
    copies = Pair.copies + (160, 280)

    def __init__(self, image, records):
        super().__init__(image)
        self.real.remove(Inline.entry)
        self.real.add(CHILD)
        self.link(image, records, DIRECT)

    def run(self, entry, args):
        require(entry == PAIR, "sequence entry")
        return super().run(PARENT, args)

    def step(self, row):
        if row.va == CHILD:
            self.operations.append((self.regs[cpu.RDI], self.regs[cpu.RSI]))
        if row.va in (PARENT + 0x9F, PARENT + 0xAE):
            self.amounts.append(self.regs[cpu.RAX])
        return super().step(row)


def verify(image, records):
    parent, child = records["parent"], records["child"]
    raw = bytes.fromhex(parent["raw"])
    start = image.offset(PAIR)
    original = image.blob[start:start + len(raw)]
    require(image.exact_fde(PAIR) == (PAIR, PAIR + len(raw)), "caller FDE")
    require(image.exact_fde(Inline.entry) == (Inline.entry, 0x55E16CA), "closure FDE")
    mask = {x + j for x, *_ in parent["fields"] for j in range(4)}
    require(len(mask) == 48, "caller mask")
    require(all(x == y or i in mask for i, (x, y) in enumerate(zip(raw, original))),
            "caller non-relocation difference")
    calls = [x for x, k, add, name in parent["fields"]
             if name == ".text." + child["symbol"] and k == 4 and add == -4]
    require(calls == [0x9B, 0xAA], "compiled call sites")
    for x in calls:
        require(original[x - 1] == 0xE8 and
                PAIR + x + 4 + struct.unpack_from("<i", original, x)[0] == Inline.entry,
                "target call")
    print("caller bytes", len(raw), "equal outside", len(mask), "relocation bytes")
    print("closure bytes", len(bytes.fromhex(child["raw"])), "node", 0x55E16CA - Inline.entry)
    require(len(child["table"]) == 4, "operation entries")
    print("operation destinations in compiled closure", [hex(i) for i in child["table"]])
    pos = image.offset(0x927AF8)
    offsets = struct.unpack_from("<4i", image.blob, pos)
    targets = [0x927AF8 + off - Inline.entry for off in offsets]
    print("operation destinations in target closure", [hex(i) for i in targets])
    require(targets == [0x9B, 0x91, 0x91, 0x9B], "target dispatch")
    actual, rebuilt = setup(Observe(image)), setup(Linked(image, records))
    print("unresolved fields", len(rebuilt.unresolved))
    counts = Counter()
    for i, case in enumerate(cases()):
        a, b = actual.trial(case), rebuilt.trial(case)
        require(a == b, f"pair {i} mismatch {[j for j in range(len(a)) if a[j] != b[j]]}")
        counts["records"] += len(a[1])
        counts["updates"] += len(a[2])
        counts["allocations"] += len(a[3])
        order = [Inline.entry if v == CHILD else v for v in rebuilt.visits]
        require(actual.visits == order, f"pair {i} helper order")
        counts["visits"] += len(order)
    require(i + 1 == 504 and rebuilt.real <= rebuilt.seen, "incomplete comparison")
    print("cases", i + 1, dict(counts))
    case = next(cases())
    for flags, present in ((0, True), (257, True), (1, False)):
        require(actual.trial(case, flags, present) == rebuilt.trial(case, flags, present),
                "blocked or absent")
    bad = copy.deepcopy(records)
    bad["child"]["table"][3] = child["table"][1]
    changed = setup(Linked(image, bad))
    require(changed.trial(case, 257)[0] != actual.trial(case, 257)[0], "operation mutation")
    print("detected replaced withdrawal table entry")
    bad = copy.deepcopy(records)
    bad["parent"]["fields"][0][3] = "unresolved"
    try:
        setup(Linked(image, bad)).trial(case)
    except cpu.Halt as exc:
        require("unmodelled call" in str(exc), "wrong missing-call failure")
        print("detected broken first closure link")
    else:
        raise cpu.EvidenceError("accepted broken link")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = cpu.load_image(expected=SHA)
    print("node #115", SHA)
    if args.deps:
        result = extract(args.deps)
        if args.write:
            RECORD.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        require(result == json.loads(RECORD.read_text()), "compiled records")
    verify(image, json.loads(RECORD.read_text()))
