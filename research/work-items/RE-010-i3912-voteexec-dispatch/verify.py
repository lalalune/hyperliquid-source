"""Replay the static #115 selectors, normal and exceptional edges, and Rust projections."""
import argparse
import bisect
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require
from elf_index import sections
from fde_extents import eh_frame_records
from unwind_compare_115 import parse_lsda

NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Executor, table, G arm, call, setter, field offset.
ROWS = [
    (0x28cd7a0, 0x5fc024, 0x28cf27a, 0x28cf299, 0x2bee670, 0x10e8),
    (0x538cd30, 0x92246c, 0x538e811, 0x538e830, 0x54c9a90, 0x10e8),
    (0x5397b50, 0x9226b4, 0x5399631, 0x5399650, 0x54c9b80, 0x1c58),
]


def part(data, sec):
    return data[sec["offset"]:sec["offset"] + sec["size"]]


class Target:
    def __init__(self, data):
        require(digest(data) == SHA, "wrong #115 image")
        self.data = data
        secs = sections(data)
        self.secs = {s["name"]: s for s in secs if s["address"] and s["type"] != 8}
        self.frames = {r["start"]: r for r in eh_frame_records(data, secs)[1]}
        self.rela = {a: dest for a, info, dest in struct.iter_unpack(
            "<QQq", part(data, self.secs[".rela.dyn"])) if info == 8}

    def read(self, address, n):
        for sec in self.secs.values():
            offset = address - sec["address"]
            if 0 <= offset <= sec["size"] - n:
                pos = sec["offset"] + offset
                return self.data[pos:pos + n]
        raise ValueError(f"outside target: {address:#x}")

    def body(self, entry):
        return self.read(entry, self.frames[entry]["end"] - entry)

    def label(self, address):
        n, = struct.unpack("<Q", self.read(address + 8, 8))
        return self.read(self.rela[address], n).decode("ascii")

EXEC = [row[0] for row in ROWS]
TABLE = [row[1] for row in ROWS]
LENGTHS = [45860, 44573, 44573]
# In-memory order of the five contiguous i32 tables. The child sequence
# for kkk and mmm uses the same writer. All three name arrays must agree.
WRITER = {
    "": (114, 0x28ebdf0, 0x5fc954, [0x643f1a8, 0x6491fa8, 0x64a7038]),
    "mmm": (4, 0x28dc0f0, 0x5fc324, [0x643eda8, 0x6491df8, 0x64a6c68]),
    "kkk": (4, 0x28dc0f0, 0x5fc324, [0x643eda8, 0x6491df8, 0x64a6c68]),
    "DD": (18, 0x28e3f50, 0x5fc454, [0x643e4a8, 0x6491878, 0x64a64c8]),
    "BB": (6, 0x28da630, 0x5fc284, [0x643f948, 0x64926f8, 0x64a7788]),
}
CHAINS = {
    "DD": [0x28ec1ad, 0x2618929, 0x2281fd6],
    "BB": [0x28ec90f, 0x261fd89, 0x22853f6],
    "kkk": [0x28ee674, 0x2627e79, 0x2285876],
    "mmm": [0x28ebf60, 0x2621f39, 0x2283316],
}
UNWIND = 0x63f0a50
NORETURN = {0x1680c10, 0x1680c30, 0x1680cab, UNWIND}
CALLERS = [
    [0x28ce0e4, 0x29139e4, 0x2913fe2, 0x2bf0528],
    [0x50d41cb, 0x50d47c2, 0x538d66c, 0x54cd7e9],
    [0x50d37bb, 0x50d3db2, 0x539848c, 0x54cd299],
]


def hx(n):
    return f"{n:x}" if isinstance(n, int) else n


def targets(image, table, count):
    return [table + d for d, in struct.iter_unpack("<i", image.read(table, count * 4))]


def disassemble(image, entry):
    end = image.frames[entry]["end"]
    output = subprocess.check_output([
        shutil.which("gobjdump") or "objdump", "-dw", "-Mintel",
        "--start-address=" + hex(entry), "--stop-address=" + hex(end), str(NODE)
    ], text=True)
    ins, rip = {}, {}
    cursor = entry
    for addr, data, desc in re.findall(r"^ *([0-9a-f]+):\t([^\t\n]+)\t([^\n]+)", output, re.M):
        pc, blob = int(addr, 16), bytes.fromhex(data)
        require(pc == cursor and image.read(pc, len(blob)) == blob, "instruction extent")
        cursor += len(blob)
        op, _, comment = desc.partition("#")
        ins[pc] = " ".join(op.split("<")[0].split())
        if comment.strip() and "[rip" in op:
            rip[pc] = int(comment.split()[0], 16)
    require(cursor == end, "incomplete disassembly")
    return ins, rip


def writers(image):
    names, observed, writers = {}, {}, {}
    for family, (count, entry, table, arrays) in WRITER.items():
        keys = [image.label(arrays[0] + 16 * i) for i in range(count)]
        require(len(set(keys)) == count, "duplicate labels")
        for address in arrays[1:]:
            require(keys == [image.label(address + 16 * i) for i in range(count)], "label copies")
        names[family] = keys
        if entry in writers:
            continue
        ins, rip = disassemble(image, entry)
        writers[entry] = ins
        following = dict(zip(ins, list(ins)[1:]))
        require(table in rip.values(), "missing writer table")
        arms = targets(image, table, count)
        records = []
        for i, (key, arm) in enumerate(zip(keys, arms)):
            pc, label, seen = arm, None, []
            for _ in range(25):
                op = ins[pc]
                seen.append(op)
                if op.startswith(("lea r9,[rip", "lea rsi,[rip")):
                    label = rip[pc]
                if label is not None and op.startswith("call "):
                    break
                pc = int(op.split()[1], 16) if op.startswith("jmp ") else following[pc]
            require(op.startswith("call ") and label is not None and
                    image.read(label, len(key)) == key.encode(), "writer label")
            require(f"push {len(key):#x}" in seen or f"mov edx,{len(key):#x}" in seen, "writer length")
            if family == "":
                require(f"mov r8d,{i:#x}" in seen or i == 0 and "xor r8d,r8d" in seen, "writer slot")
                if key in CHAINS:
                    require(CHAINS[key][0] == pc, "child writer call")
            records.append([i, key, hx(arm), hx(label), hx(pc)])
        observed[hx(entry)] = dict(table=hx(table), names=list(map(hx, arrays)), slots=records)
    for key, callsites in CHAINS.items():
        entry = WRITER[""][1]
        for site in callsites:
            if entry not in writers:
                writers[entry] = disassemble(image, entry)[0]
            op = writers[entry][site]
            require(op.startswith("call ") and image.read(site, 1) == b"\xe8", "child writer edge")
            entry = int(op.split()[1], 16)
        require(entry == WRITER[key][1], "wrong child writer")
    return names, observed


def xrefs(image):
    text = image.secs[".text"]
    start, size = text["offset"], text["size"]
    found = defaultdict(list)
    for m in re.compile(rb"[\xe8\xe9]").finditer(image.data, start, start + size - 4):
        pc = m.start() + text["address"] - start
        dest = pc + 5 + struct.unpack_from("<i", image.data, m.start() + 1)[0]
        if dest in EXEC:
            found[dest].append(pc)
    require([found[k] for k in EXEC] == CALLERS, "extra or missing E8/E9 candidates")
    require(not set(EXEC).intersection(image.rela.values()), "unexpected RELATIVE edge")
    starts = sorted(image.frames)
    used, refs = {}, {}
    for dest in EXEC:
        refs[hx(dest)] = {}
        for pc in found[dest]:
            entry = starts[bisect.bisect_right(starts, pc) - 1]
            if entry not in used:
                used[entry] = disassemble(image, entry)[0]
            require(used[entry].get(pc) == "call " + hx(dest), "invalid incoming call")
            refs[hx(dest)][hx(pc)] = hx(entry)
    return refs


def imports(image):
    strings = part(image.data, image.secs[".dynstr"])
    symbols = part(image.data, image.secs[".dynsym"])
    external = {}
    for section in [".rela.dyn", ".rela.plt"]:
        for addr, info, _ in struct.iter_unpack("<QQq", part(image.data, image.secs[section])):
            if info & 0xffffffff in (6, 7):
                i, = struct.unpack_from("<I", symbols, (info >> 32) * 24)
                external[addr] = strings[i:strings.index(b"\0", i)].decode()
    require(image.read(UNWIND, 2) == b"\xff\x25", "unwind plt")
    unwind_slot = UNWIND + 6 + struct.unpack("<i", image.read(UNWIND + 2, 4))[0]
    require(external[unwind_slot] == "_Unwind_Resume", "unwind binding")
    require(external[0x64df508] == "memcpy" and external[0x64dfb50] == "memcmp", "imports")
    return external


class Graph:
    def __init__(self, image, i, names, external):
        self.i, self.entry, self.base = i, EXEC[i], TABLE[i]
        self.frame = image.frames[self.entry]
        require(len(image.body(self.entry)) == LENGTHS[i], "body size")
        self.ops, self.rip = disassemble(image, self.entry)
        self.after = dict(zip(self.ops, list(self.ops)[1:]))
        self.slots, self.roots, self.switches = {}, {}, {}
        offset = 0
        for family, labels in names.items():
            base = self.base + offset * 4
            for j, (key, pc) in enumerate(zip(labels, targets(image, base, len(labels)))):
                require(pc in self.ops, "branch alignment")
                path = f"{family}.{key}" if family else key
                self.slots[path] = (base + j * 4, pc)
                if path not in CHAINS:
                    self.roots[path] = pc
            self.check_switch(family, base)
            offset += len(labels)
        require(len(set(pc for _, pc in self.slots.values())) == 146 and
                len(self.roots) == 142, "slot cardinality")

        self.call, self.binding, self.loads = {}, {}, {}
        for pc, op in self.ops.items():
            if not op.startswith("call "):
                continue
            arg = op[5:]
            if arg == "QWORD PTR [rax+0x20]":
                self.binding[pc], self.call[pc] = "dynamic", "[rax+0x20]"
            elif re.fullmatch("[0-9a-f]+", arg):
                self.binding[pc], self.call[pc] = "direct", int(arg, 16)
                require(image.read(pc, 1) == b"\xe8", "direct call")
            else:
                if arg.startswith("QWORD PTR [rip"):
                    slot = self.rip[pc]
                    self.binding[pc] = "rip@" + hx(slot)
                else:
                    require(arg in ("rbp", "r13", "r15"), "unexpected register")
                    previous = max(a for a in self.rip if a < pc and
                                   self.ops[a].startswith("mov " + arg + ",QWORD PTR [rip"))
                    self.loads[pc] = previous
                    slot = self.rip[previous]
                    self.binding[pc] = f"{arg}@{hx(previous)}:{hx(slot)}"
                self.call[pc] = image.rela[slot] if slot in image.rela else external[slot]
            dest = self.call[pc]
            require(dest in image.frames or dest in (UNWIND, "memcpy", "memcmp", "[rax+0x20]"),
                    f"call outside FDE starts at {pc:x} -> {dest}")
        sec = image.secs[".gcc_except_table"]
        lsda = self.frame["lsda"] + sec["offset"] - sec["address"]
        self.lsda = parse_lsda(image.data, lsda, sec["offset"] + sec["size"], lambda *a: a)
        require(not self.lsda["types"], "unexpected type")
        self.pads = {}
        for off, size, pad, action in self.lsda["sites"]:
            if pad:
                require(self.entry + pad in self.ops, "landing pad alignment")
            for pc in self.call:
                if off <= pc - self.entry < off + size:
                    require(pc not in self.pads, "overlapping LSDA ranges")
                    self.pads[pc] = self.entry + pad if pad else None
        self.leaves, self.first = {}, {}
        self.users, self.cleanup = defaultdict(list), defaultdict(list)
        roots = set(self.roots.values())
        normal = self.walk(self.entry)
        for key in CHAINS:
            normal |= self.walk(self.slots[key][1])
        for key, pc in self.roots.items():
            path = self.leaves[key] = self.walk(pc)
            require(path.intersection(roots) == {pc}, "overlapping leaves")
            normal |= path
            self.first[key] = self.call.keys() & self.walk(pc, first=True)
            for site in self.call.keys() & path:
                self.users[site].append(key)
                if site in self.loads:
                    # The load must dominate its use on every route to this call.
                    require(site not in self.walk(pc, stop=self.loads[site]), "register load bypass")
        cold = set()
        for pad in sorted({self.entry + p for _, _, p, _ in self.lsda["sites"] if p}):
            reached = self.walk(pad)
            cold |= reached
            for site in self.call.keys() & reached:
                self.cleanup[site].append(pad)
        require(self.users.keys() | self.cleanup.keys() == self.call.keys(), "unclassified call")
        require(not self.users.keys() & self.cleanup.keys(), "mixed call classification")
        require([self.users[pc] for pc in self.call if self.binding[pc] == "dynamic"] ==
                [["EE"], ["EE"]], "dynamic users")
        recursive = [self.users[pc] for pc, dest in self.call.items() if dest == self.entry]
        require(recursive == [["ttt"]], "recursion users")
        self.normal, self.cold = normal, cold
        self.unassigned = self.ops.keys() - (normal | cold)
        self.locations = []
        for pc, address in self.rip.items():
            if not self.ops[pc].startswith("lea ") or address not in image.rela:
                continue
            n, = struct.unpack("<Q", image.read(address + 8, 8))
            if not 1 <= n < 160:
                continue
            try:
                path = image.label(address)
            except (ValueError, UnicodeDecodeError):
                continue
            if path.endswith(".rs") and path.isprintable():
                line, col = struct.unpack("<II", image.read(address + 16, 8))
                routes = [k for k, reach in self.leaves.items() if pc in reach]
                self.locations.append([hx(pc), hx(address), path, line, col, routes])
        source = [r[3:] for r in self.locations if r[2] == "l1/src/action/vote_global.rs"]
        require(source == [[1504, 40, ["BB.L"]]], "VoteGlobal location")

    def check_switch(self, family, base):
        pc = self.slots[family][1] if family else self.entry
        ops, addresses = [], []
        for _ in range(32):
            addresses.append(pc)
            op = self.ops[pc]
            ops.append(op)
            if op.startswith("jmp "):
                break
            pc = self.after[pc]
        require(op.startswith("jmp r") and self.rip.get(addresses[-4])
                == base, "switch base")
        self.switches[pc] = base
        dst, src = ("rcx", "rax") if family in ("", "DD") else (
            ("rdx", "rsi") if family == "BB" else ("rax", "rcx"))
        require(ops[-4].startswith("lea " + src + ",[rip") and
                ops[-3:] == [f"movsxd {dst},DWORD PTR [{src}+{dst}*4]",
                            f"add {dst},{src}", "jmp " + dst], "indexed switch")
        tag = "r14" if self.i == 0 else "rbp"
        if not family or family == "DD":
            sub, alt = ("0x2", "0x1") if family else ("0x14", "0x4d")
            require(ops[-9:-5] == ["mov rax," + tag, "sub rax," + sub,
                                  "mov ecx," + alt, "cmovae rcx,rax"], "niche switch")
            if not family:
                require(ops[-11:-9] == ["mov r15,rsi", "mov " + tag + ",QWORD PTR [rsi]"],
                        "outer input")
        elif family == "BB":
            require(ops[:-4] == ["movabs rbx,0x8000000000000000", "mov rax,QWORD PTR [r15+0x8]",
                                 "lea rcx,[rax+rbx*1]", "dec rcx", "cmp rax,rbx", "mov edx,0x2",
                                 "cmova rdx,rcx", "movzx ecx,BYTE PTR [r15+0x10]"], "BB switch")
        else:
            require(ops[:-4] == ["mov rax,QWORD PTR [r15+0x8]"], "nested input")

    def walk(self, start, first=False, stop=None):
        seen, pending = set(), [start]
        while pending:
            pc = pending.pop()
            if pc in seen or pc == stop:
                continue
            seen.add(pc)
            op = self.ops[pc]
            if op in ("ret", "ud2", "int3") or pc in self.switches:
                continue
            if pc in self.call and (first or self.call[pc] in NORETURN):
                continue
            if op.startswith("j"):
                pending.append(int(op.split()[1], 16))
                if op.startswith("jmp "):
                    continue
            pending.append(self.after[pc])
        return seen

    def summary(self, image):
        fields = {k: hx(self.frame[k]) for k in ["start", "end", "fde", "cie", "lsda"]}
        return dict(**fields, sha256=digest(image.body(self.entry)), table=hx(self.base),
                    table_sha256=digest(image.read(self.base, 146 * 4)),
                    switches={hx(k): hx(v) for k, v in self.switches.items()},
                    instructions=len(self.ops), normal=len(self.normal), exceptional=len(self.cold),
                    unassigned={hx(pc): image.read(pc, self.after[pc]-pc).hex() for pc in self.unassigned},
                    lsda_sha256=digest(self.lsda["raw"]), sites=len(self.lsda["sites"]),
                    normal_calls=len(self.users), cleanup_calls=len(self.cleanup),
                    bindings=dict(Counter(b.split("@")[0] for b in self.binding.values())),
                    locations=self.locations)


# These constants come from the successful stores, with the two compact
# layouts written first. The wide body is checked again at its own offsets.
FLAGS = {
    "DD.e": 0x7bc, "DD.P": 0x7ba, "DD.Ps": 0x7bb, "DD.mu": 0x6f0, "DD.dp": 0x7b8,
    "DD.du": 0x7b9, "y": 0x42ac, "E": 0x3e8, "Y": 0x10e4, "ee": 0x42ad, "ii": 0x37d9,
    "zz": 0xb98, "AA": 0x42ae, "CC": 0x42af, "KK": 0x2a8, "VV": 0x2a9,
    "jjj": 0x39fc, "rrr": 0xa72, "sss": 0x37db,
}
SCALARS = {
    "DD.pmv": 0x790, "DD.pma": 0x798, "DD.pmu": 0x788, "DD.mbs": 0x7b0,
    "b": 0x948, "o": 0x3f58, "kk": 0x780, "RR": 0x4270, "kkk.m": 0x39d0, "mmm.m": 0xa60,
}
SETS = {"A": 0xb78, "C": 0x41e8, "D": 0x930, "M": 0x1078, "Z": 0x1098}
LIMIT = 0xccccccccccccccc
# As in RE-005-node115-global-votes/votes.py setup(), without importing
# any native execution helpers. Only the local synthetic cases are needed.
SCENARIOS = [0, 128, 2**32, 2**64 - 1, 127, 256, 2**63, 65536]
VALUES = [0, 1, 127, 128, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**63, 2**64 - 1]
FIXTURE = HERE.parent / "RE-005-node115-global-votes/records.tsv"


def offset(n, wide):
    return n + (0xb70 if wide and n >= 0x7c0 else 0)


def expected(key, c, wide):
    """Independent case expectations from native setup and the recovered arms."""
    n, bit = SCENARIOS[c % 8], c & 1
    addr = bytes(range(c, c + 20)).hex()
    effects = []

    def at(x):
        return hx(offset(x, wide))

    def put(pos, value, width="w"):
        effects.append(f"{width}{at(pos)}={value}")

    def result(status="ok"):
        return ",".join([status] + effects)

    def rejected(value):
        return result(f"err154={value}")

    if key in FLAGS:
        put(FLAGS[key], bit, "b")
    elif key in SCALARS:
        if key == "b" and not n:
            return "erra1"
        if n >= LIMIT:
            return rejected(n)
        put(SCALARS[key], n)
    elif key in SETS:
        effects.append(f"member@{at(SETS[key])}={bit}:{addr}")
        if key == "M" and bit:
            effects.extend([f"address@{at(0x968)}={addr}", f"address@3f0={addr}"])
    elif key in ("DD.rl", "N", "UU"):
        if key == "DD.rl":
            opts = [(pos, n-i if n else 0) for i, pos in enumerate([0x730, 0x740, 0x750, 0x760])
                    if (i+c) % 3 == 1]
            opts.extend((pos, n-i) for i, pos in enumerate([0x738, 0x748, 0x758]) if c and c != i)
            order = [0x730, 0x740, 0x738, 0x750, 0x748, 0x760, 0x758]
            opts.sort(key=lambda pair: order.index(pair[0]))
        elif key == "N":
            opts = [(pos, n) for pos, active in ((0xdf8, bit), (0xf00, c >= 2)) if n and active]
        else:
            opts = [(0x258 + i * 8, VALUES[(i+c) % 12]) for i in range(7) if c and (i+c) % 3]
        for pos, value in opts:
            if value >= LIMIT:
                return rejected(value)
            put(pos, value)
        if key == "UU":
            put(0x2aa, bit, "b")
    elif key in ("e", "k", "m", "q", "jj"):
        if key == "jj" and (n & 255) > 50:
            return f"err42={n & 255}"
        if key == "q" and n >= LIMIT:
            return rejected(n)
        if key == "e":
            effects.append("lookup@" + at(0x3ac0))
        effects.append("lookup@" + at(0x7c0))
        if key in ("e", "m") and n >= LIMIT:
            return rejected(n)
        if key == "e" and n < (0x59682f << 10):
            return result("err3f")
        if key == "m" and n > (5 if bit else 1) * 10**12:
            return result("err40")
        effects.append({"e": f"perp160={n}", "k": f"rowb508={bit}", "m": f"roww4b8={n}",
                        "q": f"roww4c0={n}", "jj": f"rowb509={n & 255}"}[key])
    elif key in ("G", "X", "bb", "gg", "cc", "mm", "ooo", "yy"):
        if key == "mm" and not bit:
            return "err91"
        if n >= LIMIT:
            return rejected(n)
        if key == "G":
            if n > 50000:
                return f"err76={n}"
            put(0x10e8, 1)
            put(0x10f0, n)
        elif key == "X":
            if bit:
                effects.append("force")
                put(0x1090, n)
        elif key in ("bb", "gg"):
            x = 0x1030 if key == "bb" else (0x3380 if bit else 0x2fd0) + 0x3a0
            if not n:
                return "div0"
            ms = min(n, 0x2a300) * 0x3e8
            put(x, ms)
            put(x + 8, 0x757b12c00 // ms)
        elif key == "cc":
            if n == 0 or n > 0x2a300:
                return "err153"
            effects.append(f"clock@{at(0x1050)}={n * 1000}")
        elif key == "mm":
            if not 100 <= n < 0x493e1:
                return "err151"
            put(0x4128, n)
        elif key == "ooo":
            if not n:
                return "div0"
            if 0x2710 % n:
                return "err155"
            put(0x39c8, n)
        else:
            effects.append(f"pair@{at(0x37a0)}={1-bit}:{255-c}:{n}")
    elif key == "P":
        effects.extend([f"retain@{at(0xf08)}/{at(0xf70)}", "clear@" + at(0xe38), "clear@" + at(0xf30)])
    elif key == "S":
        effects.extend([f"contains@{at(0xf70)}={addr}", f"member@{at(0xf08)}=0:{addr}"])
    elif key == "W":
        if n >= 2:
            return f"errfa={n}"
        if not bit and n == 0:
            put(0x80, 1)
            put(0x88, 0)
    elif key == "aa":
        effects.append(f"ip@{at(0x10b0)}={bit}:c00002{c:02x}")
    elif key == "hh":
        require(not addr.startswith("00" * 18 + "08"), "unexpected hh case")
    elif key == "oo":
        if bit:
            put(0x4098, bit, "b")
            effects.append("reset@" + at(0x4058))
    elif key == "pp":
        effects.append(f"rows@{at(0x7c8)}/{at(0x7d0)}/510/140={bit}")
    elif key == "vv":
        effects.append("event0" if bit else "reset")
    elif key in ("Q", "nnn"):
        pos = 0xd88 if key == "Q" else 0x2fc0
        if bit and n >= LIMIT:
            return rejected(1 if key == "nnn" else n)
        put(pos, bit)
        if bit:
            put(pos + 8, n)
    elif key == "JJ":
        effects.append("force")
        put(0xb99, c % 3, "b")
    elif key == "YY":
        effects.append(("reset@" if c == 19 else "remove@") + at(0x4058))
    elif key == "fff":
        if bit:
            if n >= LIMIT:
                return rejected(n)
            if n > VALUES[c]:
                return "err155"
        put(0xba0, bit)
        if bit:
            put(0xba8, n)
            put(0xbb0, VALUES[c])
    elif key == "qqq":
        if n >= LIMIT:
            return rejected(n)
        put(0x660, n)
        if n:
            put(0x668, VALUES[c])
    elif key.startswith(("kkk.", "mmm.")):
        first = key.startswith("k")
        put(0x39fd if first else 0xa71, int(key.endswith(".e")), "b")
        if key.endswith(".t"):
            effects.append("sweep104" if first else "sweep106")
    elif key == "BB.b":
        effects.extend(["z" + at(0x37c8), "z" + at(0x37b8)])
    elif key == "BB.o":
        put(0xd84, 1, "b")
    elif key == "BB.L":
        put(0x37da, 1, "b")
        effects.append("event3")
    elif key == "ttt":
        if not bit:
            effects.extend(["preset88", "preset119"])
    else:
        return "external"
    return result()


def check_probe(names, data):
    cases = [line.split("\t")[:2] for line in FIXTURE.read_text().splitlines()[1:]]
    rows = [line.split("\t") for line in data.splitlines()]
    require(len(rows) == 572 and [r[:2] for r in rows] == cases, "wire fixtures")
    counts, modelled = Counter(), set()
    for word, case, outer, inner, compact, wide in rows:
        w, c, i, j = map(int, (word, case, outer, inner))
        require(i == (77 if w < 20 else w - 20), "outer selector")
        key = names[""][i]
        child = -1
        if key == "DD":
            child = w - 2 if w >= 2 else 1
        elif key == "BB":
            child = 2 if c in (0, 3) else c - 1
        elif key in ("kkk", "mmm"):
            child = c % 4
        require(j == child, "nested selector")
        if child >= 0:
            key += "." + names[key][child]
        counts[key] += 1
        for big, got in enumerate([compact, wide]):
            want = expected(key, c, big)
            require(want == got, f"projection {key} case {c} wide={big}: {want} != {got}")
        if compact != "external":
            modelled.add(key)
    require(len(counts) == 142, "incomplete selector coverage")
    return counts, modelled


def check_calls(graph, modelled):
    """Static call sites in PC order, including paths not taken by probe records."""
    i = graph.i
    def variant(a, b, c=None):
        return [a, b, b if c is None else c][i]

    reset = variant(0x2db0800, 0x4dc0bd0)
    helpers = {
        "A": variant([0x243cc80, 0x243f0e0], [0x51d3200, 0x51d7600]),
        "Z": variant([0x243cfc0, 0x243e300], [0x51d2ae0, 0x51d8660]),
        "aa": variant([0x243d310, 0x243e810], [0x51d43a0, 0x51d96a0]),
        "M": variant([0x243d110, 0x2a8cbc0, 0x2a8cc70, 0x243f260],
                     [0x51d2480, 0x4e37170, 0x4e37220, 0x51d7040]),
        "S": variant([0x2d9a900, 0x243e180], [0x4dabfe0, 0x51d9360]),
        "P": [variant(0x2317070, 0x5428d10, 0x5428e40),
              variant(0x2db0900, 0x4dc0ac0), variant(0x2db0a10, 0x4dc08e0)],
        "hh": [0x42009d0, *variant([0x243ebb0, 0x243d870], [0x51d6b50, 0x51d3a70])],
        "yy": variant([0x243f900, 0x243d9c0], [0x51d97f0, 0x51d3660]),
        "G": [ROWS[i][4]], "JJ": [0x1560a40], "X": [0x1560a40], "oo": [reset],
        "BB.L": [0x4524e40], "vv": [0x4524e40, 0x4524c20], "cc": [0x469b7e0],
        "YY": ["memcpy", *variant([0x2dcabb0, 0x2933d10, 0x2933720],
                                 [0x4ddc220, 0x53dc270, 0x53dccf0]), reset],
        "kkk.t": [variant(0x2bf8ae0, 0x54db480, 0x54db710)],
        "mmm.t": [variant(0x2bf9660, 0x54dcd30, 0x54dca80)],
        "e": [0x42017d0, 0x446b2f0],
        "ttt": [variant(0x2c677d0, 0x55e7cb0, 0x55e7dc0), variant(0x2931e00, 0x53db290),
                "memcpy", graph.entry, 0x5c87d50, 0x5c87d50, variant(0x28292b0, 0x59d0a00)],
    }
    helpers["C"] = helpers["D"] = helpers["A"]
    helpers.update(dict.fromkeys(["k", "jj", "m", "q"], [0x446b3f0]))
    require({k for k, v in graph.first.items() if not v} == modelled - helpers.keys(),
            "incomplete call-free coverage")
    for key in modelled:
        sites = sorted(graph.leaves[key].intersection(graph.call))
        require([graph.call[pc] for pc in sites] == helpers.get(key, []), "helper dispatch: " + key)
        # For address sets and yy, test the taken and fallthrough branches
        # separately. The presence of both helpers alone cannot prove polarity.
        if key in {*SETS, "aa", "yy", "hh"}:
            cmp_at, = [pc for pc in graph.leaves[key] if graph.ops[pc].startswith(
                "cmp BYTE PTR [r15+" + ("0x11" if key == "yy" else "0x8") + "],0x0")]
            branch = graph.after[cmp_at]
            test, addr = graph.ops[branch].split()
            require(test in ("je", "jne"), "set predicate")
            taken, fall = int(addr, 16), graph.after[branch]
            true, false = (taken, fall) if test == "jne" else (fall, taken)
            first, last = (1, 2) if key == "hh" else (0, len(sites) - 1)
            for start, index in [(true, first), (false, last)]:
                require(graph.walk(start, first=True).intersection(graph.call) == {sites[index]},
                        "set branch polarity: " + key)
    return helpers


def check_helpers(image, graph, helpers):
    i = graph.i
    _, _, arm, pc, setter, field = ROWS[i]
    require(graph.roots["G"] == arm and graph.call[pc] == setter, "height arm")
    body = set(disassemble(image, setter)[0].values())
    require({"cmp rdx,rcx", "cmp rdx,rdi", "mov rcx,QWORD PTR [rsi+0x28]",
             "add rcx,0xc350", "mov WORD PTR [rax],0x76", "mov WORD PTR [rax],0x77",
             f"mov QWORD PTR [rsi+{field:#x}],0x1", f"mov QWORD PTR [rsi+{field+8:#x}],rdx"} <= body,
            "height bound")
    builder = helpers["ttt"][0]
    body = set(disassemble(image, builder)[0].values())
    chain = offset(0xb9a, i == 2)
    require({f"cmp BYTE PTR [rsi+{chain:#x}],0x3", "mov WORD PTR [rax],0x6f69",
             "mov QWORD PTR [rbx],0x58", "mov QWORD PTR [rbx+0x20],0xc350",
             "mov QWORD PTR [rbx+0xf0],0x77", "movabs rax,0x886c98b76000",
             "movabs rax,0x110d9316ec000"} <= body, "preset payload")
    for entry in (0x446b2f0, 0x446b3f0, 0x42017d0):
        ops = list(disassemble(image, entry)[0].values())
        stride = "shl rbx,0x9" if entry == 0x42017d0 else "imul rbx,rsi,0x510"
        require(ops[2] == "cmp rsi,QWORD PTR [rdi+0x10]" and ops[3].startswith("jae ")
                and stride in ops and "add rbx,QWORD PTR [rdi+0x8]" in ops, "row bounds")
    ops, refs = disassemble(image, 0x42009d0)
    require(0x64e7140 in refs.values() and image.rela[0x64e7140] == 0x4200a50 and
            {"cmp rsi,0x1e", "add r15b,0xfa", "cmp r15b,0x15", "setb al"} <= set(ops.values()),
            "fixed-key predicate")
    ops, refs = disassemble(image, 0x4200a50)
    require(0x7c7548 in refs.values(), "fixed-key builder")
    keys = set()
    for pc in targets(image, 0x7c7548, 30)[6:27]:
        last = ops[list(ops)[list(ops).index(pc) + 2]]
        require(last.startswith("mov DWORD PTR [rsp-0x8],"), "fixed-key suffix")
        keys.add(image.read(refs[pc], 16) + struct.pack("<I", int(last.split(",")[1], 16)))
    require(keys == {n.to_bytes(20, "big") for n in range(0x800, 0x815)}, "fixed-key range")


def check_operands(g, modelled):
    """Record instruction witnesses for the stores and constants of each projection."""
    wide = g.i == 2
    def at(n):
        return offset(n, wide)

    stores = {k: [("BYTE", at(n))] for k, n in FLAGS.items()}
    stores.update({k: [("QWORD", at(n))] for k, n in SCALARS.items()})
    for k, offsets in {
        "W": [0x80, 0x88], "N": [0xdf8, 0xf00], "X": [0x1090], "mm": [0x4128],
        "DD.rl": [0x730, 0x740, 0x738, 0x750, 0x748, 0x760, 0x758],
        "Q": [0xd88, 0xd90], "nnn": [0x2fc0, 0x2fc8], "qqq": [0x660, 0x668],
        "bb": [0x1030, 0x1038], "gg": [0x3a0, 0x3a8], "ooo": [0x39c8],
        "fff": [0xba0, 0xba8, 0xbb0], "UU": range(0x258, 0x290, 8),
        "e": [0x160], "m": [0x4b8], "q": [0x4c0],
    }.items():
        stores[k] = [("QWORD", at(n)) for n in offsets]
    for k, offsets in {
        "JJ": [0xb99], "oo": [0x4098], "BB.L": [0x37da, 0xd84], "BB.o": [0xd84],
        "UU": [0x2aa], "k": [0x508], "jj": [0x509],
    }.items():
        stores.setdefault(k, []).extend(("BYTE", at(n)) for n in offsets)
    for sub in ["e", "n", "t"]:
        stores["kkk." + sub] = [("BYTE", at(0x39fd))]
        stores["mmm." + sub] = [("BYTE", at(0xa71))]
    stores["BB.b"] = [("XMMWORD", at(n)) for n in (0x37c8, 0x37b8)]
    stores["pp"] = [("BYTE", 0x140 + i * 0x510) for i in range(8)]
    quantities = set(SCALARS) | {"N", "Q", "nnn", "DD.rl", "UU", "fff", "qqq", "G", "X", "bb",
                               "cc", "gg", "yy", "mm", "ooo", "e", "m", "q"}
    constants = {
        "W": [0x45505948, 0x158, 0xfa], "e": [0x59682e, 0x3f], "b": [0xa1],
        "m": [0xe8d4a51000, 0x48c27395000, 0x40], "mm": [0x493e1, 0x91, 0x151],
        "ooo": [0x2710, 0x155], "cc": [0x2a301, 0x3e8, 0x153], "fff": [0x155],
        "jj": [0x33, 0x42], "pp": [0x510], "ttt": [0xf0, 0xe8, 0x86],
        "BB.L": [3], "YY": [0x8000000000000000, 0x14, 0xa8],
        "bb": [0x2a300, 0x3e8, 0x757b12c00], "gg": [0x2a300, 0x3e8, 0x757b12c00],
    }
    offsets = {
        **{key: [n] for key, n in SETS.items()}, "aa": [0x10b0], "yy": [0x37a0],
        "P": [0xf08, 0xf70, 0xe38, 0xf30], "S": [0xf08, 0xf70], "hh": [0x4250],
        "e": [0x3ac0, 0x7c0], "k": [0x7c0], "jj": [0x7c0], "m": [0x7c0, 0xb9a],
        "q": [0x7c0], "pp": [0x7c8, 0x7d0], "gg": [0x2fd0, 0x3380], "cc": [0x1050],
        "M": [0x1078, 0x968, 0x3f0], "Y": [0x1090, 0xd88], "oo": [0x4058], "YY": [0x4058],
    }
    evidence = {}
    for key in sorted(modelled):
        path = {pc: g.ops[pc] for pc in sorted(g.leaves[key])}
        anchors = {}
        for width, n in stores.get(key, []):
            pcs = [pc for pc, op in path.items() if re.match(
                rf"mov\w* {width} PTR \[\w+\+{n:#x}\],", op)]
            require(bool(pcs), f"missing {key} {width} store {n:#x}")
            anchors[f"{width} +{n:#x}"] = hx(pcs[0])
        values = constants.get(key, []) + [at(n) for n in offsets.get(key, [])]
        if key in quantities:
            values += [LIMIT, 0x154]
        for n in values:
            pcs = [pc for pc, op in path.items() if re.search(rf"\b{n:#x}\b", op)]
            require(bool(pcs), f"missing {key} operand {n:#x}")
            anchors[hex(n)] = hx(pcs[0])
        require(any(op.endswith(",0x1a2") for op in path.values()), "no success: " + key)
        evidence[key] = anchors
    return evidence


def table(rows):
    return "".join("\t".join(map(str, row)) + "\n" for row in rows)


def addresses(values):
    return ",".join(map(hx, sorted(values))) or "-"


def evidence(image, probe):
    names, writer = writers(image)
    refs = xrefs(image)
    external = imports(image)
    counts, modelled = check_probe(names, probe)
    summaries = []
    slots = [["executor", "path", "entry_i32", "bytes", "target", "cases", "projection",
              "reachable_instructions", "first_call_sites", "all_normal_sites"]]
    calls = [["executor", "site", "bytes", "binding", "destination", "lsda_pad",
              "normal_users", "cleanup_roots"]]
    lsda = [["executor", "start", "end_exclusive", "pad", "action"]]
    for i, entry in enumerate(EXEC):
        g = Graph(image, i, names, external)
        helpers = check_calls(g, modelled)
        check_helpers(image, g, helpers)
        summary = g.summary(image)
        summary["operand_pcs"] = check_operands(g, modelled)
        summaries.append(summary)
        require(g.roots.keys() == counts.keys(), "wire map disagrees with execution")
        for key, (at, pc) in g.slots.items():
            path = g.leaves[key] if key in g.roots else g.walk(pc)
            kind = "switch" if key in CHAINS else ("effects" if key in modelled else "delegate")
            ncases = sum(n for k, n in counts.items() if k.startswith(key+".")) if key in CHAINS else counts[key]
            slots.append([hx(entry), key, hx(at), image.read(at, 4).hex(), hx(pc), ncases, kind, len(path),
                          addresses(g.first.get(key, [])), addresses(g.call.keys() & path)])
        for pc, dest in g.call.items():
            end = g.after.get(pc, g.frame["end"])
            calls.append([hx(entry), hx(pc), image.read(pc, end - pc).hex(), g.binding[pc],
                          hx(dest), hx(g.pads.get(pc)) or "-", ",".join(g.users.get(pc, [])) or "-",
                          addresses(g.cleanup.get(pc, []))])
        for off, size, pad, action in g.lsda["sites"]:
            lsda.append([hx(entry), hx(entry+off), hx(entry+off+size),
                         hx(entry+pad) if pad else "-", action])
    record = dict(target=SHA, summaries=summaries, xrefs=refs, writers=writer,
                  fixture_sha256=digest(FIXTURE.read_bytes()), probe_sha256=digest(probe.encode()),
                  modelled=len(modelled), cases=sum(counts.values()),
                  compared_cases=sum(counts[k] for k in modelled), leaves=len(counts),
                  call_sites=len(calls)-1, lsda_ranges=len(lsda)-1)
    return {"records.json": json.dumps(record, indent=2, sort_keys=True) + "\n",
            "routes.tsv": table(slots), "calls.tsv": table(calls), "lsda.tsv": table(lsda)}


def replay(outputs, directory):
    for name, data in outputs.items():
        require(data == (directory / name).read_text(), "evidence mismatch in " + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, default=HERE / "probe.tsv")
    parser.add_argument("--write", action="store_true", help="regenerate the static records")
    args = parser.parse_args()
    data = args.probe.read_text()
    outputs = evidence(Target(NODE.read_bytes()), data)
    if args.write:
        for name, value in outputs.items():
            (HERE / name).write_text(value)
    else:
        require(data == (HERE / "probe.tsv").read_text(), "rebuilt Rust probe differs")
    replay(outputs, HERE)
    record = json.loads(outputs["records.json"])
    print("target", SHA)
    print("wire cases", record["cases"], "leaves", record["leaves"],
          "projected", record["modelled"], "effect cases", record["compared_cases"])
    print("call sites", record["call_sites"], "LSDA ranges", record["lsda_ranges"])
    for row in record["summaries"]:
        print("executor", row["start"], "instructions", row["instructions"],
              "normal calls", row["normal_calls"], "cleanup calls", row["cleanup_calls"],
              "dynamic", row["bindings"]["dynamic"], "operand witnesses",
              sum(map(len, row["operand_pcs"].values())))


if __name__ == "__main__":
    main()
