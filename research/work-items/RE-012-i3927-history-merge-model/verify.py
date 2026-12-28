# SPDX-License-Identifier: MIT
"""RE-012 #3927. Differential replay of both node #115 history merges."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
from struct import pack_into, unpack
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')
ROOT = HERE.parents[2]
BASE = ROOT / "src/node115-base/src/l1_map.rs"
H = runpy.run_path(str(HERE.parent / "RE-012-i3927-history-conversions/verify.py"))
x, require, NV = H["x"], H["require"], H["NV"]
from unwind_compare_115 import Object

ORIGINAL = (NV["JAILED"], NV["STAKES"])
MODEL = (0x8000000, 0x8001000)
# Bind by role, independently of instruction order. Each pair is jail, stake.
PAIRS = {
    "10insert_mut17h": (0x57EF2D0, 0x57EEC30),
    "5entry17h": (0x4DC3980, 0x4DC6230),
    "12insert_entry17h": (0x51F2460, 0x51ED5B0),
    "9pop_first17h": (0x4DE4110, 0x4DE3F20),
}
COMMON = {
    "10dying_next17h": 0x51DC470,
    "VecDeque$LT$T$C$A$GT$$u20$as$u20$core..clone..Clone": 0x582E850,
    "drop_in_place$LT$history..Stakes": 0x5B24E80,
    "drop_in_place$LT$history..l1_map": 0x5B0E060,
    "_Unwind_Resume": 0x63F0A50,
}
GOT = {"unwrap_failed": (0x64DF830, 0x1680C10), "expect_failed": (0x64DF770, 0x1680BD0),
       "panic_in_cleanup": (0x64DF4C0, 0x1680CAB)}
LITERAL = b"Out of bounds access"
BTREE = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs"
# Source coordinates differ for the reconstructed L1Map. Pair get and into_mut
# with the two corresponding cold branches, without claiming data identity.
LOCATIONS = {
    (BTREE, 306, 46): (0x64A3EB8, BTREE, 306, 46),
    (b"l1_map.rs", 148, 56): (0x649CBF0, b"base/src/l1_map/entry.rs", 60, 13),
    (b"l1_map.rs", 163, 63): (0x649CC08, b"base/src/l1_map/entry.rs", 64, 17),
}


def build():
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        shutil.copyfile(HERE / "model.rs", work / "model.rs")
        shutil.copyfile(BASE, work / "l1_map.rs")
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-name=history",
                        "-Copt-level=3", "-Ccodegen-units=16", "-Coverflow-checks=yes",
                        "-Cllvm-args=-import-instr-limit=50", "--emit=obj", "model.rs"],
                       cwd=work, check=True)
        return [Object(p.read_bytes()) for p in sorted(work.glob("*.o"))]


def data_target(objects, obj, sym):
    name, _, sec, offset, _ = obj.syms[sym]
    if not sec:
        name = obj.text(name)
        (obj, sec, offset), = [(o, s, v) for o in objects for n, _, s, v, _ in o.syms
                               if s and o.text(n) == name]
    data = obj.section(sec)[offset:]
    if data == LITERAL:
        return 0x9171A2
    _, length, line, col = unpack("<QQII", data)
    kind, ptr, add = obj.relocations(sec)[offset]
    require(kind == 1 and add == 0, "location file pointer")
    _, _, idx, start, _ = obj.syms[ptr]
    path = obj.section(idx)[start:start+length]
    return LOCATIONS[path, line, col][0]


def target_fields(image, start):
    reader = x.Machine(image).read_code
    _, end = image.exact_fde(start)
    code = reader(start, end-start)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    fields = []
    for ins in cs.disasm(code, start):
        if ins.mnemonic == "call" and ins.operands[0].type == capstone.CS_OP_IMM:
            fields.append([ins.address-start+ins.imm_offset, 4, ins.operands[0].imm])
        elif "rip" in ins.op_str:
            kind = {"lea": 2, "call": 9}[ins.mnemonic]
            fields.append([ins.address-start+ins.disp_offset, kind, ins.address+ins.size+ins.disp])
    require(ins.address+ins.size == end, "target decode")
    return code, fields


def compare(image, objects):
    read = x.Machine(image).read_code
    relative = image.relative()
    require(read(0x9171A2, len(LITERAL)) == LITERAL, "bounds literal")
    for addr, fn in GOT.values():
        require(relative[addr] == fn, "GOT")
    for addr, path, line, col in LOCATIONS.values():
        require(unpack("<QQII", read(addr, 24)) == (0, len(path), line, col)
                and read(relative[addr], len(path)) == path, "target location")

    roots = [(o, idx, o.section(idx), o.relocations(idx))
             for o in objects for names, idx, offset, size in o.functions()
             if "History$LT$V$GT$6extend" in names[0] and offset == 0 and len(o.section(idx)) == size]
    roots.sort(key=lambda r: len(r[3]))
    require([len(r[3]) for r in roots] == [16, 29], "merge pair")
    # Only validator sets are cloned by the jail instantiation. The stake
    # instantiation must share that exact monomorphization.
    jail, _, _, fields = roots[0]
    validators, = {jail.text(jail.syms[sym][0]) for kind, sym, _ in fields.values()
                   if kind == 4 and "13clone_subtree17h" in jail.text(jail.syms[sym][0])}
    records, models = [], {}
    for i, (obj, _, raw, rel) in enumerate(roots):
        bindings = {**COMMON, **{name: pair[i] for name, pair in PAIRS.items()}}
        target, fields = target_fields(image, ORIGINAL[i])
        body = bytearray(raw)
        refs = []
        for at, (kind, sym, add) in sorted(rel.items()):
            name, _, section, _, _ = obj.syms[sym]
            name = obj.text(name) or obj.section_name(section)
            require(add == -4 and raw[at:at+4] == bytes(4), "rel32")
            if kind == 2:
                dest = data_target(objects, obj, sym)
            elif kind == 9:
                dest, = [a for key, (a, _) in GOT.items() if name.endswith(key)]
            elif kind == 4 and "13clone_subtree17h" in name:
                dest = 0x521B4D0 if name == validators else 0x522E650
            else:
                require(kind == 4, "unexpected relocation")
                dest, = [a for key, a in bindings.items() if key in name]
            pack_into("<i", body, at, dest + add - (MODEL[i] + at))
            refs.append([at, kind, dest, name])
        require(Counter((k, a) for _, k, a, _ in refs) ==
                Counter((k, a) for _, k, a in fields), "external references")
        models[MODEL[i]] = bytes(body)
        records.append(dict(start=hex(ORIGINAL[i]), length=len(target), sha256=sha256(target).hexdigest(),
                            target_fields=fields, model=hex(MODEL[i]), raw=raw.hex(), references=refs,
                            model_length=len(body), placed_sha256=sha256(body).hexdigest(),
                            raw_equal_offsets=sum(a == b for a, b in zip(raw, target))))
    return records, models


class Replay(H["History"]):
    def __init__(self, image, models=None, patches=None):
        self.models = models or {}
        self.redirect = dict(zip(ORIGINAL, MODEL)) if models else {}
        super().__init__(image, patches)
        self.real |= {0x522E650, 0x51DCBD0}
        self.events = []

    def read_code(self, va, count):
        if va >= MODEL[0]:
            base = va & ~0xFFF
            body = self.models[base]
            require(va-base < len(body), "outside compiled merge")
            return body[va-base:va-base+count]
        return super().read_code(va, count)

    def allocate(self, m):
        super().allocate(m)
        self.events.append(["+", m.regs[x.RAX], m.regs[x.RDI]])

    def release(self, m):
        super().release(m)
        self.events.append(["-", m.regs[x.RDI], m.regs[x.RSI]])

    def step(self, row):
        if row.va in self.models:
            i = MODEL.index(row.va)
            require(self.r(H["ARC"]+16, 1) == 1 and self.regs[x.RDI] == H["ARC"]+(64, 24)[i],
                    "compiled guard")
            self.trace += "JS"[i]
        elif row.va in self.real and row.va not in ORIGINAL:
            self.events.append(row.va)
        pc = super().step(row)
        return self.redirect.get(pc, pc)

    def update(self, n, head, keys):
        self.events = []
        result = self.project(n, head, keys)
        return result, self.trace, self.events, sorted(self.owned.items())


def check_pair(image, models):
    target, rust = Replay(image), Replay(image, models)
    outcomes = []
    for case in (HERE.parent / "RE-012-i3927-history-conversions/cases.jsonl").read_text().splitlines():
        row = json.loads(case)
        a, b = target.update(*row[:3]), rust.update(*row[:3])
        require(a[0] == row and a == b, f"worker replay {row[:3]}")
        outcomes.append(a)
    return target, rust, outcomes


def tree(worker, root, leaves, width, weights, *, check=False):
    """Construct a borrowed depth-one tree or check its new owned copy."""
    size, keys = (320, 96) if weights else (232, 8)
    nodes = {}

    def field(ptr, data, label):
        if check:
            require(worker.raw(ptr, len(data)) == data, label)
        else:
            worker.put_bytes(ptr, data)

    def node(ptr, parent, edge, indices):
        length = size if parent else size+96
        if check:
            require(worker.owned.get(ptr) == length and ptr not in nodes, "tree ownership")
        nodes[ptr] = length
        field(ptr, NV["words"](parent), "parent")
        if parent:
            field(ptr+size-4, edge.to_bytes(2, "little"), "parent edge")
        field(ptr+size-2, len(indices).to_bytes(2, "little"), "occupancy")
        for i, ordinal in enumerate(indices):
            key = bytes([ordinal])*16 + (ordinal+1000).to_bytes(4, "little")
            field(ptr+keys+i*20, key, "validator key")
            if weights:
                field(ptr+8+i*8, NV["words"](H["MAX"]-ordinal), "weight")

    node(root, 0, 0, [i*(width+1)-1 for i in range(1, leaves)])
    for edge in range(leaves):
        slot = root+size+8*edge
        if not check:
            worker.w(slot, 8, root+size+96+size*edge)
        start = edge*(width+1)
        node(worker.r(slot, 8), root, edge, range(start, start+width))
    return nodes


def nested(worker, i, leaves, width, key):
    """Insert, collide with empty input and trim after thirty additional rounds."""
    words = NV["words"]
    worker.memory.reset()
    worker.sizes, worker.owned, worker.events = [], {}, []
    worker.trace, worker.bump = "", H["HEAP"]
    addr = H["ARC"] + (64, 24)[i]
    store, src, stride = H["KINDS"]["JS"[i]]
    worker.w(H["ARC"]+16, 1, 1)
    worker.put_bytes(addr, words(80, store, 79, 0, 5))
    count = leaves*(width+1)-1
    validators = x.HEAP_BASE+0x8000
    weights = x.HEAP_BASE+0xA000
    tree(worker, validators, leaves, width, False)
    row, empty = words(key), b""
    if i:
        tree(worker, weights, leaves, width, True)
        row += words(NV["NIL"], weights, 1, count)
        empty += words(0, 8, 0, 0)
    row += words(validators, 1, count)
    empty += words(0, 0, 0)
    borrowed = worker.raw(validators, 0x4000)

    def submit(data):
        worker.put_bytes(src, data)
        entry = MODEL[i] if worker.models else ORIGINAL[i]
        worker.run(entry, {x.RDI: addr, x.RSI: src, x.RDX: len(data)//stride})
        require(worker.raw(src, len(data)) == data and worker.raw(validators, 0x4000) == borrowed,
                "borrowed tree changed")
        cap, ptr, head, n, base = unpack("<5Q", worker.raw(addr, 40))
        require((cap, ptr, base) == (80, store, 5) and head < cap and n <= 30, "ring descriptor")
        return [ptr+((head+j) % cap)*stride for j in range(n)]

    def inspect(slot):
        require(worker.r(slot, 8) == key, "round")
        copied = {}
        if i:
            tag, root, depth, n = unpack("<4Q", worker.raw(slot+8, 32))
            require((tag, depth, n) == (NV["NIL"], 1, count), "weight descriptor")
            copied.update(tree(worker, root, leaves, width, True, check=True))
        root, depth, n = unpack("<3Q", worker.raw(slot+stride-24, 24))
        require((depth, n) == (1, count), "validator descriptor")
        copied.update(tree(worker, root, leaves, width, False, check=True))
        require(copied == worker.owned, "live tree allocations")
        return copied

    first, = submit(row)
    saved = inspect(first)
    requests = list(worker.sizes)
    same, = submit(words(key)+empty)
    require(inspect(same) == saved and worker.sizes == requests*2, "occupied copy")
    slots = submit(b"".join(words(j)+empty for j in range(1, 31)))
    rounds = sorted([key, *range(1, 31)])[-30:]
    require([worker.r(slot, 8) for slot in slots] == rounds, "trim order")
    if key in rounds:
        require(inspect(slots[-1]) == saved, "surviving tree moved")
    else:
        require(not worker.owned, "evicted tree still live")
    return worker.events, sorted(worker.owned.items())


def zero(worker, i, allocated, with_set):
    """An empty retained tree may still own a leaf. Its clone must not."""
    words = NV["words"]
    worker.memory.reset()
    worker.sizes, worker.owned, worker.events = [], {}, []
    worker.trace, worker.bump = "", H["HEAP"]
    addr = H["ARC"] + (64, 24)[i]
    store, src, stride = H["KINDS"]["JS"[i]]
    worker.w(H["ARC"]+16, 1, 1)
    worker.put_bytes(addr, words(80, store, 0, 0, 5))
    leaf = x.HEAP_BASE+0x8000
    worker.put_bytes(leaf, bytes(320+232))
    if with_set:
        worker.put_bytes(leaf+328, b"a"*20)
        worker.w(leaf+550, 2, 1)
    row = words(7)
    if i:
        row += words(NV["NIL"], leaf if allocated else 0, 0, 0)
    row += words(leaf+320 if allocated or with_set else 0, 0, int(with_set))
    worker.put_bytes(src, row)
    borrowed = worker.raw(leaf, 552)
    for repeat in (1, 2):
        entry = MODEL[i] if worker.models else ORIGINAL[i]
        worker.run(entry, {x.RDI: addr, x.RSI: src, x.RDX: 1})
        require(worker.raw(src, stride) == row and worker.raw(leaf, 552) == borrowed, "empty borrow")
        slot = store + 79*stride
        require(worker.raw(addr, 40) == words(80, store, 79, 1, 5) and worker.r(slot, 8) == 7,
                "empty insertion")
        if i:
            require(worker.raw(slot+8, 16) == words(NV["NIL"], 0) and worker.r(slot+32, 8) == 0,
                    "empty weights")
        root, depth, size = unpack("<3Q", worker.raw(slot+stride-24, 24))
        require((root, size) == (H["HEAP"] if with_set else 0, int(with_set)), "zero set")
        if with_set:
            require(depth == 0 and worker.raw(root+8, 20) == b"a"*20, "independent validator")
        require(worker.owned == ({root: 232} if with_set else {}) and
                worker.sizes == ([232]*repeat if with_set else []), "empty allocations")
    return worker.events


def fingerprint(value):
    return sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


def coverage(worker, addr, length):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    gaps, reached = [], 0
    for ins in decoder.disasm(worker.read_code(addr, length), addr):
        offset = ins.address-addr
        if ins.address in worker.seen:
            reached += ins.size
        elif gaps and gaps[-1][1] == offset:
            gaps[-1][1] += ins.size
        else:
            gaps.append([offset, offset+ins.size])
    require(reached+sum(b-a for a, b in gaps) == length, "decoded span")
    return dict(reached=reached, unvisited=gaps)


def measure(image):
    records, models = compare(image, build())
    target, rust, outcomes = check_pair(image, models)
    trees = []
    for i in (0, 1):
        for leaves, width in ((3, 10), (6, 10), (12, 11)):
            for key in (0, H["MAX"]):
                args = i, leaves, width, key
                a, b = nested(target, *args), nested(rust, *args)
                require(a == b, f"nested tree replay {args}")
                trees.append([*args, len(a[0]), len(a[1]), fingerprint(a)])
    empty = []
    for i in (0, 1):
        for allocated in (False, True):
            for with_set in ((False, True) if i else (False,)):
                args = i, allocated, with_set
                a, b = zero(target, *args), zero(rust, *args)
                require(a == b, f"empty tree {args}")
                empty.append([*args, fingerprint(a)])
    require(not rust.seen.intersection(ORIGINAL) and set(MODEL) <= rust.seen, "model dispatch")
    fdes = {image.fde(pc)[0] for pc in target.seen}
    require({image.fde(pc)[0] for pc in rust.seen if pc < MODEL[0]} == fdes-set(ORIGINAL),
            "reached helper set")
    helpers = {}
    for entry in sorted(fdes-set(ORIGINAL)):
        length = image.exact_fde(entry)[1]-entry
        helpers[hex(entry)] = [length, sha256(target.read_code(entry, length)).hexdigest()]
    for i, rec in enumerate(records):
        rec["target_trace"] = coverage(target, ORIGINAL[i], rec["length"])
        rec["model_trace"] = coverage(rust, MODEL[i], rec["model_length"])
    return dict(target=x.SHA256, roots=records, helpers=helpers, updates=len(outcomes),
                worker_sha256=fingerprint(outcomes), trees=trees, empty=empty)


if __name__ == "__main__":
    check_manifest()
    record = measure(x.load_image())
    path = HERE / "records.json"
    data = json.dumps(record, indent=2) + "\n"
    if sys.argv[1:] == ["--write"]:
        path.write_text(data)
    require(path.read_text() == data, "history merge records")
    print("Node #115", x.SHA256)
    for r in record["roots"]:
        print(r["start"], r["length"], "target bytes,", r["model_length"], "compiled bytes,",
              len(r["references"]), "references,", r["raw_equal_offsets"], "raw equal offsets")
        print("Reached", r["target_trace"]["reached"], "target bytes and",
              r["model_trace"]["reached"], "compiled bytes")
    print(record["updates"], "worker cases,", len(record["trees"]), "nested schedules,", len(record["empty"]), "empty cases,",
          len(record["helpers"]), "shared FDEs")
