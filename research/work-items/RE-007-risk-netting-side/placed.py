"""RE-007 #3916. Compare the entire 0x469b990 side, retaining the unlinked object."""
import argparse
import json
from pathlib import Path
import struct
import tempfile

import convert
import force
import joined
import layout
import reader
import verify_side
from layout import A, CSE, d, decode, elf, events, link, need, release, uw

P = Path(__file__).resolve().parent
WEIGHT = 4


def compare(t, node, code, refs, frame):
    raw = t.read(A, t.fde_extent(A))
    native = node.frame(A)
    need(len(raw) == len(code) == 783, "full FDE")
    need(all(frame[k] == native[k] for k in frame if k != "start"), "unwind")
    print("FDE", hex(native["fde"]), "CIE", frame["cie"].hex(), "CFA", frame["cfa"].hex(),
          "LSDA", frame["lsda"])
    pairs, jumps, diffs = layout.graph(code, raw, refs)
    need(not diffs and all(a == b for a, b in pairs.items()) and jumps[0] == jumps[1], "layout")
    need(code[0x1bd:0x1c8].hex() == "490faff67195e968ffffff", "signed multiply and arms")
    release.paths(code, (0x137, 0x142, 0x15b), 0x289)
    rel = elf.strip(refs)
    result = elf.bp.compare(code, raw, rel)
    need(result["relocation_qualified"] and result["raw_equal_bytes"] == 681 and
         result["equal_non_relocation_bytes"] == 679, "mask")
    print("object", code.hex())
    print("target", raw.hex())
    print("comparison", result)
    ins = decode(code)
    sites = {i.address+i.size-4: i.address for i in ins.values()
             if i.mnemonic == "call" or "rip" in i.op_str}
    need(set(sites.values()) == d.SITES.keys(), "complete reference set")
    bases, fields, mask = {}, [], set()
    placed = bytearray(code)
    for r in refs:
        off, name = r["offset"], r["symbol"]
        pc = sites[off]
        dest, role = d.SITES[pc]
        base = force.EMPTY if dest == force.EMPTY+120 else dest
        need(bases.setdefault(name, base) == base, "single base per symbol")
        need(base+r["addend"]+4 == dest, "address")
        struct.pack_into("<i", placed, off, base+r["addend"]-A-off)
        fields.append(dict(r, pc=pc, destination=dest, base=base, role=role))
        mask.update(range(off, off+4))
        print("field", hex(A+pc), hex(dest), r)
    need(placed == raw and len(mask) == 104, "placement")
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        masked = elf.bp.compare(code, bytes(bad), rel)
        need(masked["relocation_qualified"] == (i in mask) and placed != bad, "mutation")
    need(all(placed != t.read(A+k, 783) for k in (-1, 1)), "shift")
    layout.controls(code, raw, refs)
    print("placed", elf.sha(placed), "783 byte edits and two shifts rejected")
    return dict(target_sha256=elf.TARGET_SHA256, start=A, end=A+len(raw),
                target_body_sha256=elf.sha(raw), source_body_sha256=elf.sha(code),
                relocations=rel, fields=fields, comparison=result)


def related(t, node, archive, build):
    rows, lazy, units = link.inspect_archive(archive, "convert", (0x58e, 0xcea))
    need(rows[A][1:4] == build, "caller member")
    _, code, refs, _, data = rows[A]
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for slot, va in {**verify_side.SLOTS, **reader.SLOTS}.items():
        need(dyn[slot] == va, "RELATIVE")
        print("RELATIVE", hex(slot), hex(va))
    joined.compare(t, node, data, {a: rows[a][:3] for a in (joined.OUT, joined.IO, joined.INNER)})
    force.callbacks(t, node, rows, lazy, dyn)
    symbols, aliases = link.trace(t, rows, units, dyn)
    for ref in refs:
        if ref["offset"] in (712, 719, 726, 749, 756, 763):
            need(ref["symbol"] in aliases.values(), "promoted name")
    for a, sym in symbols.items():
        name = convert.SITES[a][0]
        body, fields = units[name][2][sym]
        print("formatter gap", hex(a), len(body), t.fde_extent(a), elf.sha(body), len(fields))
        print("object", body.hex())
        print("target", t.read(a, t.fde_extent(a)).hex())
    events.chain(t, node, dyn, archive, refs[12]["symbol"])
    # Compare the lookup chain in this archive against the packet's locked alternate.
    alt = joined.bind(joined.build(archive.parent.parent/"alternative", joined.dependencies(True)))
    joined.lookup(t, node, rows, alt)
    for a in [joined.MOVE, *reader.SITES]:
        name, body, fields, frame, _ = rows[a]
        native = node.frame(a)
        raw = t.read(a, t.fde_extent(a))
        changes = [k for k in frame if k != "start" and frame[k] != native[k]]
        print("dependency", hex(a), name, len(body), len(raw), len(fields), "frame changes", changes)
        print("object", body.hex())
        print("target", raw.hex())
        if len(body) == len(raw):
            result = elf.bp.compare(body, raw, elf.strip(fields))
            print("comparison", result)
        if a == reader.READ:
            need(refs[4]["symbol"] == name and not changes, "position")
            need(fields[0]["symbol"] == rows[reader.RING][0] and
                 fields[1]["symbol"] == rows[reader.DEFAULT][0], "reader callees")
            need(reader.resolve.place(a, body, fields, reader.SITES[a], {}) == raw, "position placement")
    need(refs[5]["symbol"] == rows[joined.MOVE][0], "transition")


def main(write):
    t, node = elf.Target(), uw.load_target()
    print("RE-007 #3916 #115", elf.TARGET_SHA256, hex(A), hex(A+t.fde_extent(A)))
    caller = 0x4486790
    need(t.fde_extent(caller) == 343, "caller extent")
    for pc in [0x44868a8, 0x44868b7]:
        i = decode(t.read(caller, 343))[pc-caller]
        need(i.mnemonic == "call" and caller+i.operands[0].imm == A, "xref")
        print("caller", hex(pc), i.bytes.hex())
    print(*link.LIB, f"-Cllvm-args=-likely-branch-weight={WEIGHT}", "--remap-path-prefix=<dir>=netting")
    print(*link.SIDE, CSE)
    args = events.deps()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        first = d.build(root/"first", args, [CSE], mark_weight=WEIGHT)
        need(first == d.build(root/"repeat", args, [CSE], mark_weight=WEIGHT), "repeat")
        code, refs, frame = first
        rec = compare(t, node, code, refs, frame)
        related(t, node, root/"first/libside.a", first)
        for weight, flags, length in [(4, [], 778), (0, [CSE], 787), (2, [CSE], 776), (8, [CSE], 783)]:
            other, fields, f = d.build(root/f"control{weight}", args, flags, mark_weight=weight)
            print("weight", weight or "default", flags, len(other), elf.sha(other), f["cfa"].hex(), other.hex())
            need(len(other) == length and (other == code) == (weight == 8), "control")
            if weight == 8:
                need(elf.strip(fields) == elf.strip(refs) and f == frame, "weight 8 RELA and unwind")
                layout.graph(other, t.read(A, 783), fields)
                print("weight 8 symbol differences", [(a["offset"], a["symbol"], b["symbol"])
                      for a, b in zip(refs, fields, strict=True) if a != b])
    for file, contents in [("qualified.bin", code),
                           ("qualified.json", (json.dumps(rec, sort_keys=True, indent=2)+"\n").encode())]:
        if write:
            (P/file).write_bytes(contents)
        need((P/file).read_bytes() == contents, "saved comparison")
        print(file, elf.sha(contents))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
