"""RE-001 #3906. Check Reserve map and sequence field handling."""
import argparse
import json
import re
from pathlib import Path
import struct
import sys

P = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-008-staking-proposal-key")
import verify as key
import byte_progress
from elftools.elf.elffile import ELFFile
import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RSP

A = 0x326d210
BASE = 0x702e04
TABLES = {0: 0, 2: 900, 15: 972, 16: 1872}


# Each entry is the flag's target stack offset and every direct access to it
# in the map path, in address order. Sequence data reuses the same bytes.
FLAGS = {0x70: (0x16a, 0x6e5, 0x726, 0x10a6), 0x68: (0x179, 0x93a, 0x9b4, 0x10e5)}


def stack_paths(native, compiled, labels):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def decode(b):
        ops = {i.address: i for i in md.disasm(b, 0)}
        if not (len(ops) == 1411 and sum(i.size for i in ops.values()) == len(b)):
            raise AssertionError()
        return ops

    def access(i):
        for x in i.operands:
            if x.type == X86_OP_MEM and x.mem.base == X86_REG_RSP:
                off = x.mem.disp
                if off < 0x78 and off+x.size > 0x68:
                    if not (not x.mem.index and off in FLAGS and x.size in (1, 8)):
                        raise AssertionError()
                    return off

    ops, other = decode(native), decode(compiled)
    if not (ops.keys() == other.keys()):
        raise AssertionError()
    direct = {p: access(op) for p, op in ops.items() if access(op) is not None}
    mask = {p: d for d, sites in FLAGS.items() for p in sites}
    for d, sites in FLAGS.items():
        if not ([ops[p].mnemonic for p in sites] == ["mov", "cmp", "mov", "test"]):
            raise AssertionError()
        for p in sites:
            i, j = ops[p], other[p]
            if not (access(i) == d and access(j) == (0x68 + 0x70 - d)):
                raise AssertionError()
            if not (i.disp_size == j.disp_size == 1 and i.disp_offset == j.disp_offset):
                raise AssertionError()
            if not (i.bytes[i.disp_offset] == d and j.bytes[i.disp_offset] == (0x68 + 0x70 - d)):
                raise AssertionError()
            print("map", hex(p), i.bytes.hex(), j.bytes.hex(), i.mnemonic, i.op_str)

    # Follow both arms, all table edges, and ordinary returns from calls.
    # Classify every direct slot access by the map initialization it passed.
    tables = {0x95: labels[:225], 0xd3: labels[225:243],
              0x5c1: labels[243:468], 0x5f4: labels[468:]}
    seen, pending = set(), [(0, False)]
    while pending:
        p, mapping = pending.pop()
        if (p, mapping) in seen:
            continue
        seen.add((p, mapping))
        op = ops[p]
        if p == 0x16a:
            mapping = True
        if p in direct:
            if not (mapping == (p in mask)):
                raise AssertionError(hex(p))
        if op.mnemonic == "call" and p in (0x171b, 0x181e, 0x19b3, 0x19c0, 0x19cd, 0x19da, 0x19e9, 0x19f8, 0x1a07, 0x1a16):
            continue
        if op.mnemonic in ("ret", "ud2", "int3"):
            continue
        if op.group(cs.CS_GRP_JUMP):
            x = op.operands[0]
            if x.type == X86_OP_IMM:
                pending.append((x.imm, mapping))
            else:
                pending.extend((d-A, mapping) for d in tables[p])
            if op.mnemonic == "jmp":
                continue
        pending.append((p+op.size, mapping))
    if not (direct.keys() <= {p for p, _ in seen}):
        raise AssertionError()
    if not (len({p for p, _ in seen}) == 1374):
        raise AssertionError()
    seq = sorted(direct.keys() - mask.keys())
    if not (all(ops[p].bytes == other[p].bytes for p in seq)):
        raise AssertionError()
    diff = [p for p, (x, y) in enumerate(zip(native, compiled, strict=True)) if x != y]
    if not (diff == sorted(p+ops[p].disp_offset for p in mask)):
        raise AssertionError()
    print("unchanged sequence slots", list(map(hex, seq)))
    print("reachable instructions", len({p for p, _ in seen}), "differences", list(map(hex, diff)))
    return diff


def load(folder):
    paths = sorted(folder.glob("probe.probe.*.rcgu.o"))
    paths += sorted(folder.glob("probe.fam_a_decode-*.rcgu.o"))
    return [(o, f) for o in map(key.state.Obj, paths) for f in o.funcs]


def choose(functions, binary=True):
    tokens = ("7Reserve", "9any_inner", "13ReadRefReader")
    pair, = [(o, f) for o, f in functions if all(k in f[0] for k in tokens)
             and ("12BinaryConfig" in f[0]) == binary and len(f[1]) > 6000]
    return pair


def dispatch(t, o, fn, ops):
    rel, sec = fn[2:4]
    tab, start, _ = o.referent(rel[0][2], 0)
    if not (start == 0 and o.bytes(tab) == bytes(1916) and len(o.relocs[tab]) == 479):
        raise AssertionError()
    for i, delta in TABLES.items():
        if not (o.referent(rel[i][2], 0)[0] == tab and rel[i][3] == delta-4):
            raise AssertionError()
        if not (key.visitors.rel(t, A+rel[i][0]) == BASE+delta):
            raise AssertionError()
    labels = []
    raw = t.read(BASE, 1916)
    for x in range(0, 1916, 4):
        k, label, add = o.relocs[tab][x]
        if not (k == 2 and label["st_shndx"] == sec):
            raise AssertionError()
        delta = max(v for v in TABLES.values() if v <= x)
        dest = A + label["st_value"] + add - x + delta
        if not (dest in ops):
            raise AssertionError()
        if not (dest == BASE + delta + struct.unpack_from("<i", raw, x)[0]):
            raise AssertionError()
        if not (struct.pack("<i", (dest-BASE-delta) ^ 1) != raw[x:x+4]):
            raise AssertionError()
        labels.append(dest)
    print("dispatch", len(labels), key.sha(raw), list(map(hex, labels[-9:])))
    return labels


def data(t, o, fn, dests):
    texts = {0x7cab5e: b"Wei", 0x7c8b42: b"LegMap", 0x7c61a7: b"UsdcPx"}
    literals = []
    for i, ((x, k, s, _), d) in enumerate(zip(fn[2], dests, strict=True)):
        if k != 2 or d in t.fde or i in TABLES:
            continue
        if d in texts:
            if not (t.read(d, len(texts[d])) == texts[d]):
                raise AssertionError()
            continue
        j, p, n = o.referent(s, 0)
        raw = o.bytes(j)[p:]
        if d in (0x64622f0, 0x64628d0):
            phrase = b"failed to fill whole buffer" if d == 0x64622f0 else b"struct Reserve with 10 elements"
            if not (raw == t.read(d, len(raw)) and len(phrase) == struct.unpack_from("<Q", raw, 8)[0]):
                raise AssertionError()
            kind, sym, add = o.relocs[j][p]
            sec, start, _ = o.referent(sym, add)
            if not (kind == 1 and o.bytes(sec)[start:start+len(phrase)] == t.read(t.rel[d], len(phrase)) == phrase):
                raise AssertionError()
        elif d == 0x64624d0:
            if not (raw == t.read(d, 32) == struct.pack("<4Q", 0, 16, 8, 0)):
                raise AssertionError()
            if not (t.rel[d+24] == 0x5c4f180 and o.relocs[j][p+24][0] == 1):
                raise AssertionError()
        elif d in (0x6464f60, 0x6464f78, 0x6464f90, 0x6464fa8, 0x6464fc0):
            if not (t.read(t.rel[d], 61).endswith(b"rmp-serde/src/decode.rs")):
                raise AssertionError()
            if not (raw[16:24] == t.read(d+16, 8)):
                raise AssertionError()
        elif d in (0x43351a, 0x4325c4):
            size = raw.index(0)+1
            if not (t.read(d, size) == raw[:size]):
                raise AssertionError()
        else:
            if not (len(raw) in (1, 2) and raw == t.read(d, len(raw))):
                raise AssertionError()
            literals.append(raw)
    if not (b"".join(literals) == b"lyoMpctmTPyvol"):
        raise AssertionError()
    print("missing then duplicate keys", b"".join(literals))


def helpers(t, functions, o, fn, dests):
    seen = {}
    for (x, k, s, _), d in zip(fn[2], dests, strict=True):
        name = s.name or o.sections[s["st_shndx"]].name.removeprefix(".text.")
        if d == 0x64df508:
            if not (k == 9 and name == "memcpy"):
                raise AssertionError()
            continue
        if k == 9:
            d = t.rel[d]
        if k == 2 and d not in t.fde:
            continue
        if d == 0x63f0a50:
            if not (name == "_Unwind_Resume"):
                raise AssertionError()
            continue
        if not (d in t.fde):
            raise AssertionError()
        if (d, name) in seen:
            continue
        n = t.fde[d]-d
        candidates = [(obj, f) for obj, f in functions if f[0] == name and
                      (s["st_shndx"] == "SHN_UNDEF" or obj is o)]
        r = dict(target=d, target_bytes=n, symbol=name, field=x, qualified=False)
        if len(candidates) == 1:
            (obj, child), = candidates
            b, native = child[1], t.read(d, n)
            match = key.visitors.matches(b, native, key.state.rows_for(child))
            r.update(qualified=match, source_bytes=len(b), source_sha256=key.sha(b),
                     target_sha256=key.sha(native))
            if match:
                r["bad_operands"] = key.state.operand_check(t, obj, child, d)[1]
            if d == 0x3d4f3c0:
                if not (match and "TimeSeed" in name and not r["bad_operands"]):
                    raise AssertionError()
                if not ([key.visitors.rel(t, d+y) for y, *_ in child[2]] == [0x459f78, 0x2f6ca60]):
                    raise AssertionError()
        seen[d, name] = r
        print("child", hex(d), r.get("source_bytes"), n, r["qualified"], r.get("bad_operands"))
    return list(seen.values())


def f_name(o, sym):
    return sym.name or o.sections[sym["st_shndx"]].name.removeprefix(".text.")


def check_tenth(t, child):
    d = 0x3045540
    body = child[1]
    if not ("3Ltv" in child[0] and t.fde[d] == d + len(body) == 0x304564e):
        raise AssertionError()
    native = t.read(d, len(body))
    fields = key.state.rows_for(child)
    if not (key.visitors.matches(body, native, fields)):
        raise AssertionError()
    stats = byte_progress.compare(body, native, fields)
    print("next_element raw and outside relocations", stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"])
    if not (not key.visitors.matches(body, t.read(d+1, len(body)), fields)):
        raise AssertionError()
    if not (not key.visitors.matches(body[:-1], native, fields)):
        raise AssertionError()
    wrong = bytearray(native)
    wrong[0] ^= 1
    if not (not key.visitors.matches(body, wrong, fields)):
        raise AssertionError()
    if not ([key.visitors.rel(t, d+x) for x, *_ in child[2]] == [0x64622f0, 0x64e2580]):
        raise AssertionError()
    if not (t.rel[0x64e2580] == 0x348e980):
        raise AssertionError()
    for i, (x, *_) in enumerate(child[2]):
        if not (not key.visitors.matches(body, native, fields[:i]+fields[i+1:])):
            raise AssertionError()
        wrong = bytearray(native)
        wrong[x] ^= 1
        if not (key.visitors.matches(body, wrong, fields)):
            raise AssertionError()
        if not (struct.unpack_from("<i", wrong, x)[0] != struct.unpack_from("<i", native, x)[0]):
            raise AssertionError()
    ops = key.tracker.instructions(t, d)
    for va, expected in [
        (0x3045545, "je 0x304558a"), (0x304558a, "mov qword ptr [rdi + 8], 2"),
        (0x3045592, "mov byte ptr [rdi], 9"), (0x30455cd, "cmp al, 0xc0"),
        (0x30455d1, "xor ecx, ecx"), (0x30455ff, "mov ecx, 1")]:
        if not (ops[va].mnemonic + " " + ops[va].op_str == expected):
            raise AssertionError()
        print(hex(va), ops[va].bytes.hex(), expected)
    print("tenth", hex(d), key.sha(body), key.sha(native), len(fields))
    return dict(body=body.hex(), fields=fields, **stats)


def run(t, folder):
    a = A
    functions = load(folder)
    o, fn = choose(functions)
    name, b, f, sec, pos = fn
    if not (pos == 0 and len(b) == len(o.bytes(sec)) == t.fde[a]-a == 6824):
        raise AssertionError()
    ops = key.tracker.instructions(t, a)
    native = t.read(a, len(b))
    frame = key.visitors.unwind(t, a, o, sec)
    if not (len(bytes.fromhex(frame["table"])) == 76):
        raise AssertionError()
    fields = key.state.rows_for(fn)
    stats = byte_progress.compare(b, native, fields)
    if not (not stats["relocation_qualified"] and len(f) == 117):
        raise AssertionError()
    if not (stats["raw_equal_bytes"] == 6361 and stats["equal_non_relocation_bytes"] == 6348):
        raise AssertionError()
    if not (not key.state.operand_check(t, o, fn, a)[1]):
        raise AssertionError()
    offsets = dispatch(t, o, fn, ops)
    destinations, slots, names = [], {}, {}
    placed = bytearray(b)
    for i, (x, k, s, add) in enumerate(f):
        if not (k in (2, 4, 9) and add == TABLES.get(i, 0)-4):
            raise AssertionError((i, k, add))
        if not (b[x:x+4] == bytes(4)):
            raise AssertionError()
        d = key.visitors.rel(t, a+x)
        destinations.append(d)
        if k == 9:
            slots[hex(d)] = "memcpy" if d == 0x64df508 else t.rel[d]
        symbol = s.name or o.sections[s["st_shndx"]].name
        fields[i]["symbol"] = symbol
        base = d-4-add
        if not (names.setdefault(symbol, base) == base):
            raise AssertionError()
        struct.pack_into("<i", placed, x, base+add-(a+x))
    differences = stack_paths(native, placed, offsets)
    if not ([d-a for d in offsets[-11:]] == [
        0x5f6, 0x892, 0x777, 0x7d4, 0x6e5, 0x8ef, 0x93a, 0x831, 0x9be, 0x730, 0x512]):
        raise AssertionError()
    if not (ops[a+0x6eb].op_str == hex(a+0x189b) and ops[a+0x940].op_str == hex(a+0x18f9)):
        raise AssertionError()
    if not (destinations[74] == 0x793e6c and destinations[83] == 0x7932e9):
        raise AssertionError()
    if not (t.read(destinations[74], 1) == b"M" and t.read(destinations[83], 1) == b"l"):
        raise AssertionError()
    for pos in [0x171b, 0x181e, 0x19b3, 0x19c0, 0x19cd, 0x19da, 0x19e9, 0x19f8, 0x1a07, 0x1a16]:
        if not (ops[a+pos].mnemonic == "call"):
            raise AssertionError()
        if not (t.rel[key.visitors.rel(t, a+pos+2)] in (0x1681da0, 0x1681e40)):
            raise AssertionError()
    data(t, o, fn, destinations)
    if not (destinations[4] == destinations[17] == 0x3d4f3c0):
        raise AssertionError()
    if not (destinations[31] == 0x2f793e0 and destinations[47] == 0x3045220):
        raise AssertionError()
    if not (destinations[48:51] == [0x3098940, 0x3040b90, 0x3045540]):
        raise AssertionError()
    if not (slots["0x64e4bc8"] == 0x33f9530 and slots["0x64e4bd0"] == 0x3447190):
        raise AssertionError()
    if not (ops[a+0x130e].op_str == "dword ptr [rsp + 0x28], 2"):
        raise AssertionError()
    for branch, pad, index in [(0x124c, 0x158c, 7), (0x12ed, 0x1972, 8), (0x1313, 0x198f, 9)]:
        op = ops[a+branch]
        if not (op.mnemonic == "je" and int(op.op_str, 16) == a+pad):
            raise AssertionError()
        if not (ops[a+pad+19].op_str == f"esi, {index}"):
            raise AssertionError()
    # Exercise the comparator on the actual child which does qualify.
    child = next(f for obj, f in functions if f[0] == f_name(o, fn[2][50][2]) and obj is o)
    tenth = check_tenth(t, child)
    for x, *_ in f:
        wrong = bytearray(native)
        wrong[x] ^= 1
        if not (sum(u != v for u, v in zip(wrong, placed, strict=True)) == len(differences)+1):
            raise AssertionError()
        if not (struct.unpack_from("<i", wrong, x)[0] != struct.unpack_from("<i", placed, x)[0]):
            raise AssertionError()
    print(hex(a), key.sha(b), stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"])
    children = helpers(t, functions, o, fn, destinations)
    if not (len(children) == 31 and sum(r["qualified"] for r in children) == 25):
        raise AssertionError()
    if not (all(not r.get("bad_operands") for r in children)):
        raise AssertionError()
    if not ({r["target"] for r in children if not r["qualified"]} == {
        0x16815e0, 0x30273d0, 0x2f90a40, 0x1681da0, 0x1681e40, 0x1680cab}):
        raise AssertionError()
    print("helpers", len(children), sum(r["qualified"] for r in children))
    default = choose(functions, binary=False)[1]
    print("default config", len(default[1]), key.sha(default[1]))
    row = dict(start=a, end=t.fde[a], offset=0, component="foundation", dependency="vendored-crates",
               symbol="rmp-serde any_inner for Reserve (ten fields)",
               mangled=name, body_sha256=key.sha(b), target_body_sha256=key.sha(native),
               relocations=fields, destinations=destinations, got=slots, arms=offsets, stack_differences=differences,
               unwind=frame, children=children, tenth=tenth, **stats)
    return b, dict(target_sha256=key.state.SHA, windows=[row], windows_total=1,
                   bytes_total=len(b), raw_equal_bytes=row["raw_equal_bytes"])


def comparable(doc):
    # Cargo hashes the paths to the scratch crates. Keep the original names
    # in the capture and ignore only symbol disambiguators between builds.
    def clean(s):
        s = re.sub(r"Cs[A-Za-z0-9]+_", "Cs_", s)
        s = re.sub(r"anon[.][0-9a-f]{32}[.]", "anon.", s)
        return re.sub(r"[.]llvm[.][0-9]+$", ".llvm", s)

    view = json.loads(json.dumps(doc))
    w, = view["windows"]
    w["mangled"] = clean(w["mangled"])
    names = {}
    for field in w["relocations"] + w["children"] + w["tenth"]["fields"]:
        name = field["symbol"]
        field["symbol"] = clean(name)
        if not (names.setdefault(clean(name), name) == name):
            raise AssertionError()
    return view


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not (__debug__ and len({d.resolve() for d in args.dirs}) == 3):
        raise AssertionError()
    t = key.state.Target()
    print("node115", key.state.SHA)
    with open("artifacts/node/115/hl-node", "rb") as file:
        elf = ELFFile(file)
        rel = elf.get_section_by_name(".rela.dyn")
        sym = elf.get_section(rel["sh_link"])
        item, = (r for r in rel.iter_relocations() if r["r_offset"] == 0x64df508)
        if not (item["r_info_type"] == 6 and sym.get_symbol(item["r_info_sym"]).name == "memcpy"):
            raise AssertionError()
    parent, site = 0x3733060, 0x3733194
    if not (t.fde[parent] == 0x37333a2):
        raise AssertionError()
    ins = key.tracker.instructions(t, parent)[site]
    if not (ins.bytes[0] == 232 and key.visitors.rel(t, site+1) == A):
        raise AssertionError()
    print(hex(parent), hex(site), ins.bytes.hex(), hex(A), hex(t.fde[A]))
    pool, doc = run(t, args.dirs[0])
    other, second = run(t, args.dirs[1])
    if not (pool == other and comparable(doc) == comparable(second)):
        raise AssertionError()
    obj, control = choose(load(args.dirs[2]))
    if not (len(control[1]) == 6817):
        raise AssertionError()
    if not (b"\x48\x83\xf9\x02" in control[1][0x162d:0x1638]):
        raise AssertionError()
    print("default for tenth sequence field", len(control[1]), key.sha(control[1]))
    for name, blob in [("bodies.bin", pool), ("comparison.json", json.dumps(doc, indent=2).encode()+b"\n")]:
        if args.write:
            (P/name).write_bytes(blob)
        saved = (P/name).read_bytes()
        if name == "comparison.json":
            if not (comparable(json.loads(saved)) == comparable(doc)):
                raise AssertionError()
        else:
            if not (saved == blob):
                raise AssertionError()
        print(name, key.sha(saved))
