"""Solve this one #115 function from the cleared code view and independent compiler models."""
from bisect import bisect_right
from collections import Counter, defaultdict
from types import SimpleNamespace
import struct

import capstone
import numpy as np

from model38 import ENTRY, LENGTH, SHA, digest, encode, key, refs, require
from blind import Blind, only


def hidden(fill):
    # Parse extent metadata, then remove the entire measured text before building any code index.
    node = refs.uc.load_target()
    require(digest(node.data) == SHA, "not #115")
    sec = node.secs[".text"]
    at = sec["offset"] + ENTRY - sec["address"]
    node.data = bytearray(node.data)
    node.data[at:at+LENGTH] = bytes([fill])*LENGTH
    node.data = bytes(node.data)
    holder = SimpleNamespace(elf=node, node=refs.placer.Node(node, [(ENTRY, ENTRY+LENGTH)]), native={})
    v = Blind(holder, [{"start": ENTRY, "size": LENGTH}])
    # The imported constructor also seals with CC. Exercise two independent backing fills.
    v.data[at:at+LENGTH] = bytes([fill])*LENGTH
    return v


def reject(fn):
    try:
        fn()
    except (AssertionError, ValueError, SystemExit):
        return
    raise ValueError("control survived")


def bracket(neighbours, pivot):
    left = [a for a in neighbours if a < pivot][-2:]
    right = [a for a in neighbours if a > pivot][:2]
    require(len(left) == len(right) == 2, "bracket width")
    return only(neighbours[a] for a in left + right), left + right


def unreferenced(groups, seen):
    return only(k for k, members in groups.items() if not seen.intersection(members))


def with_controls(groups, seen):
    selection = unreferenced(groups, seen)
    # An extra external use removes the unique answer, removing every use of a competitor adds one.
    reject(lambda: unreferenced(groups, seen | set(groups[selection])))
    alternate = min(k for k in groups if k != selection)
    reject(lambda: unreferenced(groups, seen - set(groups[alternate])))
    return selection


class Solver:
    def __init__(self, view, inputs):
        self.v = view
        self.model = inputs
        self.fields = {f["offset"]: f for f in inputs["reader"]["fields"]}
        self.dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.logs = {"node_sha256": SHA, "start": hex(ENTRY), "compiler_sha256": digest(encode(inputs))}
        self.answers = {}
        self.cache = {}

    def edge(self, at):
        return at+4+struct.unpack("<i", self.v.read(at, 4))[0]

    def candidate(self, offset):
        return self.v.code(self.model["shapes"][offset])

    def instructions(self, addr):
        if addr not in self.cache:
            body = self.v.read(addr, self.v.extents[addr])
            self.cache[addr] = list(self.dis.disasm_lite(body, addr))
        return self.cache[addr]

    def relative(self, addr):
        return [(pc-addr, ins, self.edge(pc+n-4)) for pc, n, ins, args in self.instructions(addr)
                if (ins == "lea" and "rip" in args) or (ins in ("call", "jmp") and n == 5 and args.startswith("0x"))]

    def assign(self, off, dest, rule):
        role = key(self.fields[off])
        require(role not in self.answers, "redundant deduction")
        self.answers[role] = (dest, rule)

    def bracket_peers(self):
        """Find other compiler bodies afresh. Do not load a target matching map."""
        rows = defaultdict(lambda: defaultdict(list))
        anchors = set()
        kinds = {key(f): f["kind"] for f in self.fields.values()}
        for shape, fields in self.model["peers"]:
            for start in self.v.code(shape):
                require(start != ENTRY and start not in anchors, "ambiguous outside model")
                anchors.add(start)
                for off, kind, addend, role in fields:
                    require(kinds[role] == kind and addend == -4, "peer relocation")
                    rows[role][start].append((off, self.edge(start+off)))
        votes = {}
        for role, sites in sorted(rows.items()):
            outside = {a: only(d for _, d in sites[a]) for a in sorted(sites)}
            chosen, support = bracket(outside, ENTRY)
            self.answers[role] = (chosen, "bracket")
            # Test other FDEs one at a time. Abstain on missing/split support, keep every miss.
            counts = Counter()
            for addr, actual in outside.items():
                try:
                    guess, _ = bracket(outside, addr)
                except (AssertionError, ValueError, SystemExit):
                    counts["abstain"] += 1
                    continue
                counts["same" if guess == actual else "wrong"] += 1
            changed = dict(outside)
            changed[support[1]] += 1
            reject(lambda: bracket(changed, ENTRY))
            reject(lambda: bracket({a: outside[a] for a in support[1:]}, ENTRY))
            votes[role] = dict(destination=hex(chosen), peers=len(outside), leave_one_out=dict(counts),
                               choices=dict(sorted(Counter(map(hex, outside.values())).items())),
                               support=[[hex(a), [hex(x) for x, _ in sites[a]]] for a in support])
        self.logs["brackets"] = votes
        self.logs["anchors"] = sorted(map(hex, anchors))

    def formatter(self, vt, name):
        """A zero-sized Expected visitor with a method writing one string of exactly this length."""
        fn = self.v.dynamic.get(vt+24)
        if self.v.extents.get(fn) != 25:
            return False
        if self.v.read(vt, 24) != struct.pack("<3Q", 0, 0, 1):
            return False
        inst = self.instructions(fn)
        if [(op, arg) for _, _, op, arg in inst[-2:]] != [("mov", f"edx, {len(name):#x}"), ("jmp", "rax")]:
            return False
        return any(ins == "lea" and self.v.read(to, len(name)) == name for _, ins, to in self.relative(fn))

    def vtables(self, offset, name):
        found = defaultdict(list)
        for addr in self.candidate(offset):
            if offset in (0xa8, 0x12e):
                # any_num hands its error to dedicated numeric Visitor methods.
                leaves = {b for _, op, b in self.relative(addr)
                          if op == "call" and 100 <= self.v.extents.get(b, 0) <= 128}
            else:
                leaves = {addr}
            for vt in {next(d for _, op, d in self.relative(b) if op == "lea") for b in leaves}:
                if self.formatter(vt, name):
                    found[vt].append(addr)
        return found

    def uses(self, goals):
        """Sweep all .text. Count only FDE-decoded instruction ends, including tail jumps."""
        section = self.v.secs[".text"]
        raw = memoryview(self.v.data)[section["offset"]:section["offset"]+section["size"]]
        starts = sorted(self.v.extents)
        octets = np.frombuffer(raw, dtype="u1")
        words = np.ndarray((len(raw)-3,), dtype="<i4", buffer=raw, strides=(1,))
        direct, rip = defaultdict(list), defaultdict(list)
        table = np.array(sorted(goals), dtype=np.int64)
        decoded = {}
        for lo in range(0, len(words)-1, 1 << 20):
            block = octets[lo:min(lo+(1 << 20), len(words)-1)]
            # rel32 call/jump opcode or RIP-relative ModR/M followed by disp32 at instruction end.
            at = lo + 1 + np.flatnonzero((block == 0xe8) | (block == 0xe9) | ((block & 0xc7) == 5))
            out = section["address"] + at + 4 + words[at]
            mask = np.isin(out, table, kind="sort")
            for off, dest in zip(at[mask].tolist(), out[mask].tolist(), strict=True):
                pc = section["address"] + off
                addr = starts[bisect_right(starts, pc)-1]
                if not addr <= pc < addr+self.v.extents[addr]:
                    continue
                if addr not in decoded:
                    decoded[addr] = {p+n-4: (n, ins, args) for p, n, ins, args in self.instructions(addr)}
                n, op, arg = decoded[addr].get(pc, (0, "", ""))
                if op in ("call", "jmp") and n == 5 and arg.startswith("0x") and int(arg, 16) == dest:
                    direct[dest].append((addr, pc, op))
                elif "rip" in arg and octets[off-1] & 0xc7 == 5:
                    rip[dest].append((addr, pc, op))
        return direct, rip

    def visitors(self):
        typ = b"struct EvmTxLookup"
        vt_rows = {}
        for off in (0xe05, 0xe8c, 0x1013, 0xa8):
            results = self.vtables(off, typ)
            vt = only(results)
            dest = only(results[vt])
            self.assign(off, only(self.v.got[dest]) if off == 0xa8 else dest, "type-formatter")
            vt_rows[hex(off)] = [len(self.candidate(off)), hex(vt), hex(self.v.dynamic[vt+24]), hex(dest)]
        require(len({vt_rows[hex(o)][1] for o in (0xe05, 0xe8c, 0x1013)}) == 1, "typed visitor")
        self.logs["formatter"] = vt_rows

        # Field visitor text alone does not distinguish generic copies. Require a complete unused family.
        arms = (0x2e5, 0x5d5, 0x773)
        pools = [self.vtables(o, b"field identifier") for o in arms]
        vtables = set.intersection(*map(set, pools))
        groups = {vt: [only(pool[vt]) for pool in pools] for vt in sorted(vtables)}
        methods = {a for members in groups.values() for a in members}
        require(len(methods) == 3*len(groups), "overlapping arm functions")
        numbers = {n for xs in self.vtables(0x12e, b"field identifier").values() for n in xs}
        slots = {only(self.v.got[n]): n for n in numbers}
        require(len(numbers) == len(slots), "number aliases")
        caller = 0x2698760
        goals = methods | numbers | set(slots) | {ENTRY, caller}
        direct, rip = self.uses(goals)
        dyn = {a: d for a, d in self.v.dynamic.items() if d in goals}
        require(dyn == slots and not set(direct).intersection(numbers | set(slots))
                and not set(rip).intersection(methods | numbers), "unexpected address-taken use")
        vt = with_controls(groups, set(direct))
        for off, dest in zip(arms, groups[vt], strict=True):
            self.assign(off, dest, "unreferenced-field-visitor")
        slot = with_controls({s: [s] for s in slots}, set(rip))
        self.assign(0x12e, slot, "unreferenced-number-slot")
        self.logs["census"] = dict(
            text_bytes=self.v.secs[".text"]["size"], pools=[len(p) for p in pools],
            complete_families=len(groups), methods=len(methods), seen_methods=len(methods & set(direct)),
            methods_selected=list(map(hex, groups[vt])), selected_vtable=hex(vt),
            numbers=len(numbers), slots=len(slots), seen_slots=len(set(slots) & set(rip)),
            slot_selected=hex(slot), selected_number=hex(slots[slot]),
            dynamic_uses=len(dyn), family_sha256=digest(encode(groups)), slots_sha256=digest(encode(slots)),
            direct_sha256=digest(encode(direct)), rip_sha256=digest(encode(rip)))
        self.callers(direct, rip, caller)

    def callers(self, direct, rip, caller):
        require(direct[ENTRY] == [(caller, caller+0x1aa, "call")] and not rip.get(ENTRY), "reader caller")
        require(direct[caller] == [(0x2a267a0, 0x2a26ad6, "call"), (0x2a26d40, 0x2a2712d, "call")],
                "both archive callers")
        windows = {}
        for start, low, high in ((caller, 0x17b, 0x1dc), (0x2a267a0, 0x322, 0x350),
                                 (0x2a26d40, 0x3d9, 0x412)):
            inst = self.instructions(start)
            windows[hex(start)] = dict(
                size=self.v.extents[start], direct=direct[start], rip=rip.get(start, []),
                context=[[hex(a), op, arg] for a, _, op, arg in inst if low <= a-start <= high])
        check = {a-caller: (op, arg) for a, _, op, arg in self.instructions(caller)}
        require(check[0x198] == ("mov", "word ptr [rsp + 0x22], 0x20")
                and check[0x1ae] == ("cmp", "byte ptr [rsp + 0x58], 9")
                and check[0x1b9] == ("movups", "xmm0, xmmword ptr [rsp + 0x60]"), "depth and success")
        skip = self.answers[key(self.fields[0x158])][0]
        nested = [o+1 for o, op, d in self.relative(skip) if op == "call" and d == skip]
        require(nested == [0x13c, 0x158, 0x1bc], "recursive skip")
        require(check[0x30a] == ("mov", "qword ptr [rbx], 0"), "discard diagnostic")
        self.logs["callers"] = dict(reader=direct[ENTRY], context=windows, skip=hex(skip), recursive=nested)

    def labels(self):
        section = self.v.secs[".rodata"]
        beginning = section["address"]
        data = self.v.read(beginning, section["size"])
        parts = [bytes.fromhex(self.fields[o]["bytes"]) for o in (0xec7, 0x120b)]
        summary, n = self.fields[0xfaf]["words"]
        message = bytes.fromhex(summary["bytes"])
        require(n["value"] == len(message), "description size")
        phrase = b"".join(parts)+message
        require(data.count(phrase) == 1, "ambiguous ordered label tuple")
        start = beginning + data.index(phrase)
        to = start + sum(map(len, parts))
        desc = only(a for a, d in self.v.dynamic.items()
                    if d == to and self.v.read(a+8, 8) == struct.pack("<Q", len(message)))
        self.assign(0xec7, start, "ordered-labels")
        self.assign(0x120b, start+len(parts[0]), "ordered-labels")
        self.assign(0xfaf, desc, "ordered-labels")
        expected, invalid = (self.answers[key(self.fields[o])][0] for o in (0xfb6, 0xfc5))
        pattern = [("lea", desc), ("lea", expected), ("jmp", invalid)]*2
        seq = only(a for a in self.candidate(0xd36)
                   if [(op, d) for _, op, d in self.relative(a)][:6] == pattern)
        self.assign(0xd36, seq, "typed-sequence")
        self.logs["labels"] = dict(counts=[data.count(x) for x in parts+[message, phrase]], start=hex(start),
                                   descriptor=hex(desc), candidates=list(map(hex, self.candidate(0xd36))),
                                   sequence=hex(seq), pattern=pattern)

    def validate(self, off, field, value):
        if off in self.model["shapes"]:
            real = self.v.dynamic[value] if field["kind"] == 9 else value
            require(real in self.candidate(off), f"{off:#x} compiler shape")
        elif "location" in field:
            name, line, col = field["location"]
            size, actual_line, actual_col = struct.unpack("<QII", self.v.read(value+8, 16))
            require(self.v.read(self.v.dynamic[value], size).endswith(name.encode())
                    and (line, col) == (actual_line, actual_col), "location")
        elif "bytes" in field:
            expected = bytes.fromhex(field["bytes"])
            require(self.v.read(value, len(expected)) == expected, "format")
        elif "words" in field:
            for i, word in enumerate(field["words"]):
                loc = value+8*i
                if "value" in word:
                    require(self.v.read(loc, 8) == struct.pack("<Q", word["value"]), "data length")
                elif "bytes" in word:
                    expected = bytes.fromhex(word["bytes"])
                    require(self.v.read(self.v.dynamic[loc], len(expected)) == expected, "data pointer")
                else:
                    require(self.v.dynamic[loc] in self.v.extents and word["role"] == "<&str as Expected>::fmt",
                            "display table")
        elif "role" in field:
            require(value == self.v.plt[field["role"]], "PLT entry")
        else:
            raise ValueError("unknown field")

    def run(self):
        reject(lambda: self.v.read(ENTRY, LENGTH))
        reject(lambda: self.v.read(ENTRY-1, 2))
        reject(lambda: self.v.read(ENTRY+LENGTH-1, 2))
        self.bracket_peers()
        self.visitors()
        self.labels()
        code = bytearray.fromhex(self.model["reader"]["body"])
        applied, tables = [], []
        for off, kind, add in self.model["relocs"]:
            f = self.fields[off]
            require(f["kind"] == kind, "kind")
            if "table" in f:
                value = self.v.switch(ENTRY, f["table"])
                tables.append((off, value, len(f["table"])))
                damaged = list(f["table"])
                damaged[len(damaged)//2] += 1
                reject(lambda: self.v.switch(ENTRY, damaged))
                symbol = tables[0][1]
                rule = "all-compiled-arms"
            else:
                value, rule = self.answers[key(f)]
                self.validate(off, f, value)
                symbol = value
            require(code[off:off+4] == bytes(4) and symbol+add+4 == value, "ET_REL addend")
            struct.pack_into("<i", code, off, symbol + add - ENTRY - off)
            applied.append(dict(offset=off, kind=kind, symbol=hex(symbol), addend=add,
                                destination=hex(value), rule=rule))
        require([(a, d-tables[0][1], n) for a, d, n in tables] ==
                [(0x89, 0, 468), (0xc7, 900, 243), (0x1f0, 972, 225)], "one switch section")
        self.logs.update(tables=tables, predictions=applied, placed_sha256=digest(code))
        return bytes(code), self.logs


def solve(inputs, fill):
    return Solver(hidden(fill), inputs).run()

