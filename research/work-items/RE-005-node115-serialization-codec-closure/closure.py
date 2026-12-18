#!/usr/bin/env python3
"""Closed inventory of the bincode-fork codecs in node 115, found by coder-argument dataflow.

A function is a codec when it hands its own coder argument (the decoder or encoder pointer it was
given) to another codec, or receives one in that position from a codec. An entry point builds the
coder on its own stack. Seeds are the scalar, array and varint leaves. No label, neighbour or caller
name takes part in the search. The target is read as data and never run.
"""
import argparse
import bisect
import collections
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DEC = [0x232b1b0, 0x2cd7960, 0x2cd79c0, 0x2cd7ac0, 0x2cd7bb0, 0x2cd7ca0, 0x2cd7d20,
       0x5821150, 0x5821250, 0x5821340, 0x5821430, 0x58214b0]
ENC = [0x2787fd0, 0x2788050, 0x27880f0, 0x2788120, 0x58220e0, 0x5822160, 0x58221e0, 0x5822260,
       0x58222e0, 0x5822370, 0x58223a0, 0x58223d0, 0x5822460]
VARINT = [0x2935ae0, 0x2935c50, 0x2935e30, 0x29360e0, 0x5659e00, 0x5822850, 0x5822910, 0x5822b90]
SEEDS = {**{s: 1 for s in DEC}, **{s: 2 for s in ENC}, **{s: 1 for s in VARINT}}
FORK_CGU = (0x1607c70, 0x1609aaa)
SLOW_VARINT = (0x5822490, 0x58225c0, 0x5822700, 0x5822710)
DROP_GLUE = (0x22faa70, 0x2a95010, 0x2aa0ec0, 0x2ac2f30, 0x4f2f630, 0x4f353a0, 0x57d7100, 0x57e1ab0, 0x57e26b0)
ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
VOLATILE = ARGS + ("rax", "r10", "r11")
FULL = {}
for family in ("rax eax ax al ah", "rbx ebx bx bl bh", "rcx ecx cx cl ch", "rdx edx dx dl dh",
               "rsi esi si sil", "rdi edi di dil", "rbp ebp bp bpl", "rsp esp sp spl"):
    for part in family.split():
        FULL[part] = family.split()[0]
for number in range(8, 16):
    for suffix in ("", "d", "w", "b"):
        FULL["r%d%s" % (number, suffix)] = "r%d" % number

spec = importlib.util.spec_from_file_location(
    "ownership115", ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py")
ownership = importlib.util.module_from_spec(spec)
sys.modules["ownership115"] = ownership
spec.loader.exec_module(ownership)


def check(ok, why):
    if not ok:
        raise ValueError(why)


class Flow:
    """Where each call site gets its argument registers from.

    A value is (n, path) for something reached from argument n by the loads in path ("+x" marks an
    interior pointer), ("L", offset) for a stack address, ("abs", address) for a constant, or None.
    """

    def __init__(self, image, extents):
        self.image, self.end, self.cache = image, extents, {}
        self.engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.engine.detail = True

    def table(self, state, index):
        """Destinations of a jump through a register: PC-relative tables the state points at."""
        found = set()
        for value in state.values():
            if value[0] != "abs" or not self.image.within(value[1], ".rodata"):
                continue
            place = self.image.offset(value[1])
            for _ in range(600):
                target = value[1] + int.from_bytes(self.image.data[place:place + 4], "little", signed=True)
                if target not in index:
                    break
                found.add(index[target])
                place += 4
        return sorted(found)

    def calls(self, start):
        if start in self.cache:
            return self.cache[start]
        image, end = self.image, self.end[start]
        place = image.offset(start)
        code = list(self.engine.disasm(image.data[place:place + end - start], start))
        index = {ins.address: n for n, ins in enumerate(code)}
        first = {("r", r): (n, ()) for n, r in enumerate(ARGS)}
        first[("r", "rsp")] = ("L", 0)
        states, work, sites, steps = {0: first}, [0], {}, 0
        while work:
            steps += 1
            check(steps < 200000, "dataflow did not settle in %x" % start)
            n = work.pop()
            state, ins = dict(states[n]), code[n]
            name, ops = ins.mnemonic, ins.operands

            def reg(op):
                return FULL.get(ins.reg_name(op.reg))

            def address(op):
                if op.mem.index or not op.mem.base:
                    return None
                base = ins.reg_name(op.mem.base)
                if base == "rip":
                    return ("abs", ins.address + ins.size + op.mem.disp)
                value = state.get(("r", FULL.get(base)))
                if value is None or value[0] == "abs":
                    return None
                if value[0] == "L":
                    return ("L", value[1] + op.mem.disp)
                return (value[0], value[1] + (op.mem.disp,))

            def put(key, value):
                if value is None:
                    state.pop(key, None)
                else:
                    state[key] = value

            table = []
            if name == "jmp" and ops[0].type == x86.X86_OP_REG:
                table = self.table(state, index)
            inside = name == "jmp" and ops[0].type == x86.X86_OP_IMM and start <= ops[0].imm < end
            if table:
                following = table
            elif name == "call" or (name == "jmp" and not inside):
                op, target = ops[0], None
                if op.type == x86.X86_OP_IMM:
                    target = op.imm
                elif op.type == x86.X86_OP_MEM:
                    where = address(op)
                    target = image.relative.get(where[1]) if where and where[0] == "abs" else None
                else:
                    value = state.get(("r", reg(op)))
                    target = value[1] if value and value[0] == "abs" else None
                sites[ins.address] = (target, {r: state.get(("r", r)) for r in ARGS})
                for r in VOLATILE:
                    state.pop(("r", r), None)
                following = [n + 1] if name == "call" else []
            elif name == "jmp":
                following = [index.get(ops[0].imm)]
            elif name[0] == "j":
                following = [n + 1, index.get(ops[0].imm)]
            elif name in ("ret", "ud2", "int3"):
                following = []
            else:
                following = [n + 1]
                self.step(state, ins, reg, address, put)
            for m in following:
                if m is None or m >= len(code):
                    continue
                if m not in states:
                    states[m] = dict(state)
                    work.append(m)
                else:
                    merged = {k: v for k, v in states[m].items() if state.get(k) == v}
                    if len(merged) != len(states[m]):
                        states[m] = merged
                        work.append(m)
        self.cache[start] = [(a,) + sites[a] for a in sorted(sites)]
        return self.cache[start]

    def step(self, state, ins, reg, address, put):
        """Effect of one straight-line instruction."""
        name, ops = ins.mnemonic, ins.operands
        is_reg = bool(ops) and ops[0].type == x86.X86_OP_REG
        if name in ("mov", "lea", "movabs") and len(ops) == 2:
            out, source, value = ops[0], ops[1], None
            if source.type == x86.X86_OP_REG and source.size == 8:
                value = state.get(("r", reg(source)))
            elif source.type == x86.X86_OP_MEM:
                where = address(source)
                if where and name == "lea":
                    value = where
                    if where[0] not in ("abs", "L"):
                        last = where[1][-1]
                        value = (where[0], where[1][:-1] + (("+%x" % last,) if last else ()))
                elif where and source.size == 8:
                    if where[0] == "abs":
                        held = self.image.relative.get(where[1])
                        value = ("abs", held) if held else None
                    elif where[0] == "L":
                        value = state.get(("m", where[1]))
                    elif len(where[1]) <= 4:
                        value = where
            if is_reg:
                put(("r", reg(out)), value)
            else:
                where = address(out)
                if where and where[0] == "L":
                    put(("m", where[1]), value)
        elif name in ("push", "pop") and state.get(("r", "rsp")):
            top = state[("r", "rsp")][1]
            if name == "push":
                put(("m", top - 8), state.get(("r", reg(ops[0]))) if is_reg else None)
                state[("r", "rsp")] = ("L", top - 8)
            else:
                put(("r", reg(ops[0])), state.get(("m", top)))
                state[("r", "rsp")] = ("L", top + 8)
        elif name in ("add", "sub") and is_reg and reg(ops[0]) == "rsp" and ops[1].type == x86.X86_OP_IMM and state.get(("r", "rsp")):
            state[("r", "rsp")] = ("L", state[("r", "rsp")][1] + (ops[1].imm if name == "add" else -ops[1].imm))
        else:
            for number in ins.regs_access()[1]:
                changed = FULL.get(ins.reg_name(number))
                if changed and changed != "rsp":
                    state.pop(("r", changed), None)
            if ops and ops[0].type == x86.X86_OP_MEM and name not in ("cmp", "test"):
                where = address(ops[0])
                if where and where[0] == "L":
                    for delta in range(0, ops[0].size, 8):
                        state.pop(("m", where[1] + delta), None)


def search(flow, incoming, library, seeds, met=None):
    """Fixpoint over the call graph: coder position, reason, entry points, leftovers, conflicts.

    library holds functions that are never codecs; met collects those the search was stopped at.
    """
    position, reason = dict(seeds), {s: "seed" for s in seeds}
    entry, leftover, conflict = collections.defaultdict(set), collections.defaultdict(set), set()
    changed = True
    while changed:
        changed = False
        for f in sorted({c for s in position for c in incoming.get(s, ())}):
            for _, target, regs in flow.calls(f):
                if target not in position:
                    continue
                value = regs[ARGS[position[target]]]
                if value is None or value[0] == "abs":
                    leftover[f].add(target)
                elif value[0] == "L":
                    entry[f].add(target)
                else:
                    path = value[1]
                    plain = len(path) <= 1 and not any(isinstance(p, str) for p in path)
                    writer = target in VARINT and len(path) <= 2 and not any(isinstance(p, str) for p in path[:-1])
                    if not plain and not writer:
                        leftover[f].add(target)
                    elif f not in position:
                        position[f], reason[f], changed = value[0], "forwards to %x" % target, True
                    elif position[f] != value[0]:
                        conflict.add((f, target))
        for f in sorted(set(entry) - set(position)):
            built = {regs["rdx"] for _, t, regs in flow.calls(f)
                     if position.get(t) == 2 and regs["rdx"] and regs["rdx"][0] == "L"}
            for _, t, regs in flow.calls(f):
                receives = (regs["rdx"] in built and regs["rdi"] and regs["rdi"][0] == "L"
                            and regs["rdi"] != regs["rdx"])
                if t in flow.end and t not in position and t not in entry and receives:
                    if t in library:
                        if met is not None:
                            met.add(t)
                        continue
                    position[t], reason[t], changed = 2, "coder built by %x" % f, True
        for f in sorted(position):
            slot = position[f]
            for at, t, regs in flow.calls(f):
                if t not in flow.end:
                    continue
                if t in library:
                    if met is not None and slot in (1, 2) and regs[ARGS[slot]] == (slot, ()):
                        met.add(t)
                    continue
                if t not in position and slot in (1, 2) and regs[ARGS[slot]] == (slot, ()):
                    position[t], reason[t], changed = slot, "receives from %x" % f, True
                element = regs["rdx"]
                passed = element[1] if element and element[0] == "abs" else None
                if position.get(t) == 1 and passed in flow.end and passed not in position:
                    if passed in library:
                        if met is not None:
                            met.add(passed)
                        continue
                    position[passed], reason[passed], changed = 1, "element function at %x" % at, True
    entry = {f: t for f, t in entry.items() if f not in position}
    leftover = {f: t for f, t in leftover.items() if f not in position and f not in entry}
    return position, reason, entry, leftover, conflict


def load():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(data).hexdigest() == SHA, "target digest")
    image, fdes, rows = ownership.graph(3)
    extents, starts = dict(fdes), [s for s, _ in fdes]

    def containing(va):
        i = bisect.bisect_right(starts, va) - 1
        return starts[i] if i >= 0 and va < fdes[i][1] else None

    incoming = collections.defaultdict(set)
    for start, branches, taken, _, _ in rows:
        for target in branches | taken:
            owner = containing(target)
            if owner is not None and owner != start:
                incoming[owner].add(start)
    locations = image.locations()
    located = {s for s, _, _, refs, _ in rows if any("bincode-fork" in locations.get(r, "") for r in refs)}
    return image, extents, incoming, located


def windows():
    import byte_progress
    return {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"]
            if w["target"] == "node115" and w.get("comparison_mode") != "extent-mismatch"}


def build(boundary=None):
    image, extents, incoming, located = load()
    registry = windows()
    tagged = {s for s, w in registry.items() if w.get("dependency")}
    if boundary is None:
        library = {s for s in tagged if registry[s]["dependency"] != "vendored-crates"}
    else:
        library = {int(s, 16) for s in boundary}
        check(library <= tagged, "boundary function is no longer registered as library code")
    flow = Flow(image, extents)
    check(all(s in extents for s in SEEDS), "seed is not a function start")
    met = set()
    position, reason, entry, leftover, conflict = search(flow, incoming, library, SEEDS, met)
    closure = set(position) | set(entry) | set(leftover)
    check(not conflict, "coder position conflicts")
    check(located <= closure, "fork Location function outside the closure")
    short = []
    for seed in sorted(SEEDS):
        rest = {s: p for s, p in SEEDS.items() if s != seed}
        p, _, e, l, c = search(flow, incoming, library, rest)
        missing = closure - (set(p) | set(e) | set(l))
        if missing or c:
            short.append({"seed": hex(seed), "lost": sorted(map(hex, missing)), "conflicts": len(c)})
    wrong = dict(SEEDS)
    wrong[0x5821150] = 2
    check(search(flow, incoming, library, wrong)[4], "a seed with the wrong argument index was accepted")
    roles = {}
    for s in extents:
        if s in position:
            kind = "varint" if s in VARINT else "decoder" if position[s] == 1 else "encoder"
            roles[s] = (kind, reason[s])
        elif s in entry:
            roles[s] = ("entry", "builds the coder for " + " ".join("%x" % t for t in sorted(entry[s])[:4]))
        elif s in leftover:
            roles[s] = ("codec, coder not traced", "calls " + " ".join("%x" % t for t in sorted(leftover[s])))
        elif s in SLOW_VARINT:
            roles[s] = ("varint", "slow path called by the integer decoders")
        elif FORK_CGU[0] <= s < FORK_CGU[1]:
            roles[s] = ("fork error formatting", "inside the fork codegen unit")
        elif s in DROP_GLUE:
            roles[s] = ("drop glue", "registered drop glue of codec values")
    rows = []
    for s in sorted(roles):
        w = registry.get(s)
        owner = "serialization" if w is None else w["component"]
        if w and w.get("dependency"):
            owner = "dependency:" + w["dependency"]
        rows.append((s, extents[s], *roles[s], "yes" if s in located else "no", owner, "compared" if w else "uncompared"))
    digest = hashlib.sha256("".join("%x %x %s\n" % r[:3] for r in rows).encode()).hexdigest()

    def total(chosen):
        chosen = list(chosen)
        return [len(chosen), sum(r[1] - r[0] for r in chosen)]

    mine = [r for r in rows if r[5] == "serialization"]
    records = {
        "schema_version": 1, "issue": 3907, "target_sha256": SHA,
        "target_data": {
            "functions": len(rows), "bytes": total(rows)[1], "inventory_sha256": digest,
            "by_role": {k: total(r for r in rows if r[2] == k) for k in sorted({r[2] for r in rows})},
            "forwarding_codecs": len(position), "entry_points": len(entry),
            "coder_not_traced": sorted(map(hex, leftover)), "position_conflicts": len(conflict),
            "fork_location_functions": len(located), "fork_location_functions_inside": len(located & closure),
            "library_boundary": sorted(map(hex, met)), "seeds": len(SEEDS), "seeds_whose_removal_loses_functions": short},
        "registry_snapshot": {
            "owners": {k: total(r for r in rows if r[5] == k) for k in sorted({r[5] for r in rows})},
            "serialization_functions": total(mine),
            "serialization_compared": total(r for r in mine if r[6] == "compared"),
            "serialization_uncompared": total(r for r in mine if r[6] != "compared"),
            "registered_serialization_outside_inventory": sorted(
                hex(s) for s, w in registry.items()
                if w["component"] == "serialization" and not w.get("dependency") and s not in roles)}}
    table = "start\tend\tbytes\trole\tbasis\tfork_location\towner\tstate\n" + "".join(
        "%#x\t%#x\t%d\t%s\t%s\t%s\t%s\t%s\n" % (r[0], r[1], r[1] - r[0], *r[2:]) for r in rows)
    return records, table


def compare(records, table, live):
    check(records["target_sha256"] == SHA, "target digest")
    check(records["target_data"] == live["target_data"], "target-derived counts differ")
    rows = [line.split("\t") for line in table.splitlines()[1:]]
    digest = hashlib.sha256("".join("%s %s %s\n" % (r[0][2:], r[1][2:], r[3]) for r in rows).encode()).hexdigest()
    check(digest == records["target_data"]["inventory_sha256"], "inventory rows differ")
    check(all(int(r[1], 16) - int(r[0], 16) == int(r[2]) for r in rows), "row extent")
    mine = [r for r in rows if r[6] == "serialization"]
    check([len(mine), sum(int(r[2]) for r in mine)] == records["registry_snapshot"]["serialization_functions"], "owned total")


def controls(records, table, live):
    broken = copy.deepcopy(records)
    broken["target_data"]["entry_points"] += 1
    lines = table.splitlines(keepends=True)
    moved = lines[1].split("\t")
    moved[1] = hex(int(moved[1], 16) + 1)
    cases = [(broken, table), (records, "".join(lines[:5] + lines[6:])),
             (records, "".join([lines[0], "\t".join(moved)] + lines[2:])),
             (records, table.replace("\tserialization\t", "\tconsensus\t", 1))]
    rejected = 0
    for r, t in cases:
        try:
            compare(r, t, live)
        except ValueError:
            rejected += 1
    check(rejected == len(cases), "a corrupted record was accepted")
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        live, table = build()
        (HERE / "records.json").write_text(json.dumps(live, indent=1) + "\n")
        (HERE / "inventory.tsv").write_text(table)
    records = json.loads((HERE / "records.json").read_text())
    committed = (HERE / "inventory.tsv").read_text()
    live, _ = build(records["target_data"]["library_boundary"])
    compare(records, committed, live)
    rejected = controls(records, committed, live)
    data, snap = live["target_data"], live["registry_snapshot"]
    print("functions %d, %d bytes" % (data["functions"], data["bytes"]))
    for role, (n, size) in data["by_role"].items():
        print("  %-24s %4d %7d B" % (role, n, size))
    print("coder not traced:", " ".join(data["coder_not_traced"]))
    print("library functions the search stopped at: %d" % len(data["library_boundary"]))
    print("position conflicts %d; fork Location functions inside %d of %d" % (
        data["position_conflicts"], data["fork_location_functions_inside"], data["fork_location_functions"]))
    print("leave one seed out: %d of %d seeds lose functions: %s" % (
        len(data["seeds_whose_removal_loses_functions"]), data["seeds"],
        "; ".join("%s loses %s" % (s["seed"], " ".join(s["lost"])) for s in data["seeds_whose_removal_loses_functions"])))
    print("registry now:", json.dumps(snap["owners"]))
    print("serialization owns %d (%d B): compared %d (%d B), uncompared %d (%d B)" % (
        *snap["serialization_functions"], *snap["serialization_compared"], *snap["serialization_uncompared"]))
    print("registered serialization windows outside the inventory:", snap["registered_serialization_outside_inventory"])
    print("PASS, %d corrupted records rejected, wrong-argument seed rejected" % rejected)


if __name__ == "__main__":
    main()
