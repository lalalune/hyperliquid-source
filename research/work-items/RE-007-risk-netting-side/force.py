"""RE-007 #3916. Check the eager account default on both lookup outcomes."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
import struct
import tempfile

from elftools.elf.elffile import ELFFile

import convert
import events
import joined
import link
import reader
from joined import A, MOVE, P, decode, elf, need, uw

EMPTY, TABLE, ONCE = 0x64fda80, 0x648c498, 0x64df9f0
METHODS = {24: 0x44dd1b0, 32: 0x44db370}
RUST = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"


def location(t, dyn, obj, name, va, column):
    sec = obj.get_section_by_name(name)
    r, = obj.get_section_by_name(".rela"+name).iter_relocations()
    need((r["r_info_type"], r["r_offset"]) == (1, 0), "file ABS64")
    symbol = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    start = symbol["st_value"] + r["r_addend"]
    path = obj.get_section(symbol["st_shndx"]).data()[start:start+len(RUST)]
    need(path == RUST == elf.rodata(t, dyn[va], len(RUST)), "file")
    need(sec.data() == elf.rodata(t, va, 24) ==
         struct.pack("<QQII", 0, len(RUST), 219, column), "Location")
    print("Location", hex(va), hex(dyn[va]), sec.data().hex())


def callbacks(t, node, rows, lazy, dyn):
    _, _, refs, _, data = rows[A]
    obj = ELFFile(BytesIO(data))
    funcs = elf.functions(data)
    for k in (1, 2, 6, 7):
        need(refs[k]["symbol"] == refs[1]["symbol"] and
             refs[k]["addend"] == (116 if k in (1, 7) else -4), "one account")
    need(lazy == elf.rodata(t, EMPTY, 128) == bytes(120)+struct.pack("<Q", 3), "default bytes")
    vt = obj.get_section_by_name(refs[8]["symbol"])
    need(vt.data() == elf.rodata(t, TABLE, 40) ==
         struct.pack("<5Q", 0, 8, 8, 0, 0), "Once vtable")
    for base, size, destinations in [(EMPTY, 128, {0: reader.INIT}), (TABLE, 40, METHODS)]:
        actual = {k: dyn[base+k] for k in range(size) if base+k in dyn}
        need(actual == destinations, "RELATIVE pointers")
        print("RELATIVE", hex(base), [(off, hex(va)) for off, va in actual.items()])
    location(t, dyn, obj, refs[9]["symbol"], TABLE+40, 20)
    methods = dict(convert.pointers(obj, vt))
    need(methods.keys() == METHODS.keys(), "two ABS64 pointers")
    pair = []
    for k, marker in [(24, "vtable.shim"), (32, "call_once_force")]:
        name, va = methods[k], METHODS[k]
        need(marker in name, "callback role")
        body, fields = funcs[name]
        need([(r["offset"], r["kind"]) for r in fields] == [(122, 2), (128, 9), (134, 9)],
             "callback fields")
        need("option13unwrap_failed" in fields[1]["symbol"] and
             "lazy_lock14panic_poisoned" in fields[2]["symbol"], "panic edges")
        location(t, dyn, obj, fields[0]["symbol"], TABLE+64, 49)
        print("ABS64", k, name)
        pair.append(events.compare(t, node, [(data, obj, funcs)], name, va,
                                   [TABLE+64, 0x64df830, 0x64dffd0]))
    need(pair[0] == pair[1] and t.read(METHODS[24], 138) != t.read(METHODS[32], 138),
         "one unplaced body, distinct PCs")


# Object PC to (role, object displacement, node displacement). The same
# physical slot is reused after the corresponding call returns.
SLOTS = {
    0x19: ("side", 20, 12), 0xf1: ("side", 20, 12),
    0x2c: ("key tail", 48, 32), 0x34: ("key", 32, 16), 0x41: ("key", 32, 16),
    0x72: ("summary", 56, 48), 0x87: ("margin", 64, 56), 0x95: ("value", 56, 48),
    0xc7: ("position", 168, 272), 0x111: ("position", 168, 272),
    0x10c: ("transition result", 56, 48),
    0x1e5: ("capture", 24, 160), 0x1ea: ("capture", 24, 160),
    0x1ef: ("closure", 56, 48), 0x209: ("closure", 56, 48),
    0x2d3: ("margin ZST", 19, 11), 0x2f8: ("quantity ZST", 19, 11),
}
BRANCH = {
    0x53: ("jne", 0x1de, 0x1d9), 0x8f: ("js", 0x2be, 0x2c5),
    0xa5: ("jo", 0x224, 0x225), 0xba: ("jo", 0x1cd, 0x1c8),
    0xe5: ("js", 0x2e3, 0x2ea), 0x21f: ("jmp", 0x59, 0x59),
    0x250: ("jmp", 0xab, 0xab),
}
BLOCKS = [(0, 0x127, 0, 0x127), (0x1de, 0x255, 0x1d9, 0x256),
          (0x2be, 0x308, 0x2c5, 0x30f)]


def entry(row, raw, aliases, verbose=False):
    _, code, refs, _, _ = row
    need((len(code), len(raw), len(refs)) == (776, 783, 26), "caller extents")
    x, y = decode(code), decode(raw)
    fields = {r["offset"]: r for r in refs}
    targets = {pc: dest for pc, dest, _ in joined.SITES}
    used, slots, jumps = set(), set(), set()
    counts = []
    for a, stop, b, end in BLOCKS:
        if verbose:
            print("object", hex(a), code[a:stop].hex())
            print("target", hex(A+b), raw[b:end].hex())
        start = a
        same = 0
        while a < stop:
            i, j = x[a], y[b]
            need(i.mnemonic == j.mnemonic, "opcode")
            if a in SLOTS:
                role, p, q = SLOTS[a]
                need("rsp" in i.op_str and i.op_str.replace(hex(p), hex(q)) == j.op_str and
                     (i.disp, j.disp) == (p, q), "slot")
                if verbose:
                    print("slot", hex(a), hex(A+b), role, hex(p), hex(q))
                slots.add(a)
            elif a in BRANCH:
                need((i.mnemonic, i.operands[0].imm, j.operands[0].imm) == BRANCH[a], "branch")
                need(i.bytes[:-4] == j.bytes[:-4] and i.imm_size == j.imm_size == 4, "branch width")
                jumps.add(a)
            elif b in targets:
                field = a+i.size-4
                r = fields[field]
                dest = targets[b]
                kind = 4 if dest in (joined.GET, MOVE) else 9 if i.mnemonic == "call" else 2
                need((r["kind"], r["width"], r["addend"]) ==
                     (kind, 4, 116 if dest == EMPTY+120 else -4), "RELA")
                need(r["symbol"] == aliases[dest], "edge name")
                need(i.bytes[-4:] == bytes(4) and i.bytes[:-4] == j.bytes[:-4], "field")
                need(A+b+j.size+struct.unpack("<i", j.bytes[-4:])[0] == dest, "binding")
                used.add(field)
            else:
                need(i.bytes == j.bytes, "instruction")
                same += i.size
            a += i.size
            b += j.size
        need((a, b) == (stop, end), "range")
        counts.append((stop-start, same))
    need(slots == SLOTS.keys() and jumps == BRANCH.keys(), "sites")
    need(used == {r["offset"] for r in refs[:13]+refs[18:]}, "21 fields")
    if verbose:
        print("object bytes and unchanged instruction bytes", counts)
        print("fields", sorted(used))


def unwind(frame, native):
    for key in ("cie", "personality", "lsda", "sites", "types", "filters"):
        need(frame[key] == native[key], key)
    need(frame["cie"][12] == 1 and frame["lsda"] is None, "alignment")
    for f, size, pc in [(frame, 776, 0x1bb), (native, 783, 0x19f)]:
        cfa = f["cfa"]
        need(f["range"] == size and cfa[35] == 3, "advance_loc2")
        need(17+struct.unpack_from("<H", cfa, 36)[0] == pc+7, "after add rsp")
        print("CFA", cfa.hex(), "restore", hex(pc+7))
    need([i for i, (a, b) in enumerate(zip(frame["cfa"], native["cfa"], strict=True))
          if a != b] == [36], "one advance differs")


def caller(t, node, rows, aliases):
    row = rows[A]
    refs = row[2]
    raw = t.read(A, t.fde_extent(A))
    print("unmatched", hex(A), len(row[1]), len(raw), elf.sha(row[1]), elf.sha(raw))
    unwind(row[3], node.frame(A))
    names = {**aliases, joined.GET: rows[joined.GET][0], MOVE: rows[MOVE][0],
             EMPTY: refs[1]["symbol"], EMPTY+120: refs[1]["symbol"],
             0x64e6d20: "cross", 0x64e7b48: rows[reader.READ][0],
             TABLE: refs[8]["symbol"], TABLE+40: refs[9]["symbol"],
             ONCE: refs[10]["symbol"], events.GAP: refs[11]["symbol"],
             events.SLOT: refs[12]["symbol"], convert.PANIC: refs[21]["symbol"]}
    need("Once4call" in names[ONCE], "Once callee")
    entry(row, raw, names, True)
    # Change each displacement independently, keeping decode boundaries.
    bad = bytearray(raw)
    mutations = 0
    for a, stop, b, end in BLOCKS:
        for pc, i in decode(raw[b:end]).items():
            if i.disp_size:
                pos = i.disp_offset
            elif i.mnemonic.startswith("j") or i.mnemonic == "call":
                pos = i.imm_offset
            else:
                continue
            at = b+pc+pos
            bad[at] ^= 1
            try:
                entry(row, bad, names)
            except ValueError:
                mutations += 1
            else:
                raise ValueError("displacement accepted")
            bad[at] ^= 1
    print("displacements rejected", mutations)


def check(root, args, t, node, dyn):
    rows, lazy, units = link.build(root, args, source=events.source, vt_fields=(0x58e, 0xcea))
    archive = root/"libside.a"
    evidence = StringIO()
    with redirect_stdout(evidence):
        reader.verify(t, node, rows, lazy)
        name = events.callers(t, rows, dyn)
        events.chain(t, node, dyn, archive, name)
        symbols, aliases = link.trace(t, rows, units, dyn)
        convert.check_methods(t, node, units, dyn, symbols)
    print("reader, recorder and two conversion paths", elf.sha(evidence.getvalue().encode()))
    for k, va in {**reader.SLOTS, **events.GOT, convert.WRITE: 0x1686bd0,
                  convert.PAD: 0x167fa70, convert.PANIC: 0x1680c30}.items():
        need(dyn[k] == va, "dynamic edge")
    callbacks(t, node, rows, lazy, dyn)
    caller(t, node, rows, aliases)
    for base, offset in [(TABLE, 24), (TABLE, 32), (EMPTY, 0), (TABLE, 8)]:
        bad = dict(dyn)
        bad[base+offset] = METHODS[32] if offset == 24 else METHODS[24]
        try:
            with redirect_stdout(StringIO()):
                callbacks(t, node, rows, lazy, bad)
        except ValueError:
            continue
        raise ValueError("bad RELATIVE")
    print("four wrong RELATIVE controls rejected")
    return rows[A][:4]


def main():
    t, node = elf.Target(), uw.load_target()
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    print(*link.LIB, "--remap-path-prefix=<build-dir>=netting --crate-name convert")
    print(*link.SIDE)
    args = events.deps()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        first, repeat = StringIO(), StringIO()
        with redirect_stdout(first):
            a = check(Path(tmp)/"first", args, t, node, dyn)
        with redirect_stdout(repeat):
            b = check(Path(tmp)/"repeat", args, t, node, dyn)
        need(a == b and first.getvalue() == repeat.getvalue(), "repeat")
        print(first.getvalue(), end="")
        print("two builds agree")


if __name__ == "__main__":
    main()
