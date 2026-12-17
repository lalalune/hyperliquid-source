"""Static RE-009 comparison of the #115 apply_block round-outcome map helpers."""
import argparse
import bisect
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import elf_index
from dispatch import ROOT, LocalData, Target, compare, imports, mutations, operands, require, sha

PROBE = HERE / "probe"
BASE = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "-Awarnings"]
ONE = ["-Ccodegen-units=1", "-Clto=off"]
THIN = ["-Ccodegen-units=16", "-Clto=thin"]
APPLY_BLOCK = (0x2D23610, 0x5A04E40, 0x5A06600)

# role: (probe, symbol token, #115 bodies)
BODIES = {
    "bundle_drop": ("outcomes", "drop_in_place$LT$outcomes..Bundle$GT$17h",
                    (0x2DDFAA0, 0x242D350, 0x2300FF0, 0x26AB2B0, 0x1C54F90, 0x5B11F60)),
    "pair_drop": ("outcomes", "drop_in_place$LT$$LP$u64$C$outcomes..Bundle$RP$$GT$17h", (0x24AD3C0,)),
    "bundle_vec_drop": ("outcomes", "drop_in_place$LT$alloc..vec..Vec$LT$outcomes..Bundle$GT$$GT$17h",
                        (0x2DE4F80, 0x2303A90, 0x2AA32C0)),
    "pair_vec_drop": ("outcomes", "drop_in_place$LT$alloc..vec..Vec$LT$$LP$u64$C$outcomes..Bundle$RP$$GT$$GT$17h",
                      (0x2430E80, 0x2304840)),
    "executed_drop": ("outcomes", "drop_in_place$LT$outcomes..Executed$LT$core..result..Result$LT$",
                      (0x230D1E0, 0x230C350, 0x5B20C00, 0x5B1F750)),
    "executed_vec_drop": ("outcomes", "drop_in_place$LT$alloc..vec..Vec$LT$outcomes..Executed$LT$core..result..Result$LT$",
                          (0x2DFB1E0, 0x2312100, 0x5B26500)),
    "executed_vec_drop_far": ("outcomes", "drop_in_place$LT$alloc..vec..Vec$LT$outcomes..Executed$LT$outcomes..FarOutcome$GT$",
                              (0x5A4EDA0, 0x56373E0)),
    "pair_into_iter_drop": ("rounds", "vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",
                            (0x28281B0,)),
    "tree_iter_guard_drop": ("rounds", "IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$..drop..DropGuard$LT$u64$C$rounds..Bundle$C$",
                             (0x2481850,)),
    "tree_drop": ("rounds", "btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h", (0x247A260,)),
    "deque_drop": ("rounds", "VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h", (0x24FEB30,)),
    "deque_search": ("rounds", "VecDeque$LT$T$C$A$GT$16binary_search_by17h", (0x24C8560, 0x57F8CD0)),
    "tree_bulk_push": ("rounds", "$GT$9bulk_push17h", (0x1D09A40,)),
    "tree_from_deque": ("convert", "btree..map..BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator$LT$",
                        (0x23B8E90,)),
    "deque_insert": ("convert", "VecDeque$LT$T$C$A$GT$10insert_mut17h", (0x24BE7C0,)),
}
# #115 destination: (accepted compiler symbol tokens, open)
CODE = {
    0x230F410: (("Result$LT$outcomes..Row$C$", "release_item"), False),
    0x5B232A0: (("Result$LT$outcomes..Row$C$", "outcomes..FarOutcome$u20$as"), False),
    0x2309B80: (("outcomes..Head$u20$as",), True),
    0x5B1D0F0: (("outcomes..Head$u20$as",), True),
    0x5B20C00: (("Executed$LT$core..result..Result$LT$", "Executed$LT$outcomes..FarOutcome"), False),
    0x230D1E0: (("Executed$LT$core..result..Result$LT$",), False),
    0x244C950: (("10dying_next17h",), False),
    0x1C54F90: (("drop_in_place$LT$rounds..Bundle$GT$",), False),
    0x1C5B790: (("DedupSortedIter$LT$u64$C$rounds..Bundle",), True),
    0x23729F0: (("vec..spec_from_iter..SpecFromIter", ), True),
    0x1D09A40: (("$GT$9bulk_push17h",), False),
    0x26D0510: (("smallsort25insertion_sort_shift_left17h",), False),
    0x2430E80: (("Vec$LT$$LP$u64$C$up..Bundle$RP$$GT$$GT$17h",), False),
    0x24DEBD0: (("9wrap_copy17h",), False),
    0x24AD3C0: (("drop_in_place$LT$$LP$u64$C$up..Bundle$RP$$GT$17h",), False),
}
GOT = {
    0x64DF4A0: (0x635DE30, "sdallocx"), 0x64DF480: (0x6355830, "malloc"),
    0x64DF4C0: (0x1680CAB, "panic_in_cleanup"), 0x64DF490: (0x141E251, "18handle_alloc_error"),
    0x64DF730: (0x1680E60, "9panicking5panic"), 0x64DF6B8: (0x1680E80, "9panicking9panic_fmt"),
    0x64DF830: (0x1680C10, "6option13unwrap_failed"), 0x64E5E60: (0x5800D70, "4grow17h"),
    0x64E5978: (0x4F40550, "14driftsort_main17h"),
}
IMPORTED = ("memmove", "memcpy")


def rustc(out):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    subprocess.run([*BASE, "--crate-type=rlib", "--crate-name=up", "-o", out / "libup.rlib", PROBE / "up.rs"],
                   cwd=ROOT, check=True)
    for name, flags in (("outcomes", ONE), ("rounds", THIN),
                        ("convert", [*THIN, "--extern", "up=%s" % (out / "libup.rlib")])):
        build(PROBE / (name + ".rs"), out / name, flags)


def build(src, out, flags):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    subprocess.run([*BASE, *flags, "--emit=obj", "--out-dir", out, src], cwd=ROOT, check=True)


def functions(folder, token):
    """Every compiled function whose symbol contains token."""
    for file in sorted(folder.glob("*.o")):
        data = file.read_bytes()
        if token.encode() not in data:
            continue
        obj = LocalData(data)
        strings = obj.read(obj.links(obj.symtab)[0])

        def name_at(offset):
            return strings[offset:strings.index(0, offset)].decode()

        for off, info, _, idx, value, size in obj.symbols:
            if info & 15 != 2 or not size or token not in name_at(off):
                continue
            require(value == 0 and size == obj.secs[idx]["size"], name_at(off))
            fields = []
            for i, section in enumerate(obj.secs):
                if section["type"] != 4 or obj.links(i) != (obj.symtab, idx):
                    continue
                for pos, rinfo, add in struct.iter_unpack("<QQq", obj.read(i)):
                    o, _, _, index, val, _ = obj.symbols[rinfo >> 32]
                    ref = name_at(o) if o else obj.secs[index]["name"]
                    kind = rinfo & 0xFFFFFFFF
                    require(kind in (2, 4, 9) and add == -4, (pos, ref))
                    fields.append((dict(offset=pos, width=4, kind=kind, addend=add), ref, (index, val)))
            yield obj, name_at(off), obj.read(idx), sorted(fields, key=lambda f: f[0]["offset"])


def constant(obj, index, value, target, va):
    """Compare a string or a core Location with its #115 counterpart by content."""
    if obj.secs[index]["name"].startswith(".data.rel.ro"):
        (pos, rinfo, add), = [r for i, s in enumerate(obj.secs) if s["type"] == 4 and obj.links(i) == (obj.symtab, index)
                              for r in struct.iter_unpack("<QQq", obj.read(i)) if r[0] == value]
        _, _, _, text, base, _ = obj.symbols[rinfo >> 32]
        size, line, col = struct.unpack("<QII", obj.read(index)[value + 8:value + 24])
        path = obj.read(text)[base + add:base + add + size]
        require(target.read(va + 8, 16) == struct.pack("<QII", size, line, col), hex(va))
        require(target.read(target.relative[va], size) == path, hex(va))
        return "%s:%d:%d" % (path.decode(), line, col)
    data = obj.read(index)[value:]
    require(target.read(va, len(data)) == data, hex(va))
    return data.rstrip(b"\0").decode("latin-1")


def bind(target, plt, glob, start, native, obj, fields):
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r["offset"] for r, _, _ in fields}, hex(start))
    links = []
    for r, ref, place in fields:
        inst, va = decoded[r["offset"]]
        row = dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va))
        if r["kind"] == 9 and va in GOT:
            dest, token = GOT[va]
            require(target.relative[va] == dest and token in ref, row)
            row["destination"] = hex(dest)
        elif r["kind"] == 9:
            require(ref in IMPORTED and glob[va] == ref, row)
            row["import"] = ref
        elif r["kind"] == 2:
            row["constant"] = constant(obj, *place, target, va)
        elif va in CODE:
            tokens, is_open = CODE[va]
            require(any(t in ref for t in tokens), row)
            if is_open:
                row["open_callee"] = len(target.body(va))
        else:
            require(ref == "_Unwind_Resume" and plt[va] == ref, row)
        links.append(row)
    return links


def globs(target):
    """GOT slots filled by name."""
    secs = target.secs if hasattr(target, "secs") else elf_index.sections(target.data)
    dyn, = [s for s in secs if s["name"] == ".dynsym"]
    text, = [s for s in secs if s["name"] == ".dynstr"]
    out = {}
    for s in secs:
        if s["type"] != 4:
            continue
        raw = target.data[s["offset"]:s["offset"] + s["size"]]
        for slot, info, _ in struct.iter_unpack("<QQq", raw):
            if info >> 32 and info & 0xFFFFFFFF == 6:
                at = text["offset"] + struct.unpack_from("<I", target.data, dyn["offset"] + 24 * (info >> 32))[0]
                out[slot] = target.data[at:target.data.index(0, at)].decode()
    return out


def callers(target):
    """Functions holding a direct call or jump to each FDE start."""
    _, ents = elf_index.unwind_index(target.data)
    starts = sorted(e["start"] for e in ents)
    known = set(starts)
    text, = [s for s in elf_index.sections(target.data) if s["name"] == ".text"]
    code = target.data[text["offset"]:text["offset"] + text["size"]]
    found = {}
    for m in re.finditer(rb"(?=[\xe8\xe9]|\x0f[\x80-\x8f])", code):
        at = m.start() + (2 if code[m.start()] == 15 else 1)
        dest = text["address"] + at + 4 + int.from_bytes(code[at:at + 4], "little", signed=True)
        if dest in known:
            src = starts[bisect.bisect_right(starts, text["address"] + m.start()) - 1]
            if src != dest:
                found.setdefault(dest, set()).add(src)
    return found


def only_apply_block(found, taken, start, seen=()):
    """True when every chain of direct callers ends in apply_block and no address on it is stored."""
    if start in APPLY_BLOCK:
        return True
    up = found.get(start, set()) - set(seen)
    return start not in taken and bool(up) and all(only_apply_block(found, taken, c, (*seen, start)) for c in up)


def controls(out, target):
    def verdict(label, source, flags, change, token, start):
        text = (PROBE / (source + ".rs")).read_text()
        new = text
        for old, repl in change:
            require(old in new, old)
            new = new.replace(old, repl)
        folder = out / "control"
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir()
        (folder / (source + ".rs")).write_text(new.replace('include!("alloc.rs")', 'include!("%s")' % (PROBE / "alloc.rs")))
        build(folder / (source + ".rs"), folder / "o", flags)
        native = target.body(start)
        sizes, hit = [], False
        for _, _, body, fields in functions(folder / "o", token):
            sizes.append(len(body))
            hit |= len(body) == len(native) and compare(body, native, [f for f, _, _ in fields])["relocation_qualified"]
        require(not hit, label)
        row = dict(control=label, start=hex(start), native_bytes=len(native), body_bytes=sorted(sizes))
        print("rejected", row)
        return row

    far = ["-Ccodegen-units=16", "-Clto=thin"]
    return [
        verdict("24-byte bundle head", "outcomes", ONE, [("head: [u8; 32]", "head: [u8; 24]"),
                ("size_of::<Bundle>() == 0x38", "size_of::<Bundle>() == 0x30"),
                ("size_of::<(u64, Bundle)>() == 0x40", "size_of::<(u64, Bundle)>() == 0x38")],
                BODIES["bundle_vec_drop"][1], 0x2DE4F80),
        verdict("sixteen code generation units", "outcomes", far, [], BODIES["bundle_vec_drop"][1], 0x2DE4F80),
        verdict("descending key order", "rounds", THIN, [("e.0.cmp(k)", "k.cmp(&e.0)")],
                BODIES["deque_search"][1], 0x24C8560),
        verdict("pair type local to the crate", "rounds", THIN, [], BODIES["deque_insert"][1], 0x24BE7C0),
        verdict("pair type local to the crate", "rounds", THIN, [], BODIES["tree_from_deque"][1], 0x23B8E90),
    ]


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    plt, glob, found = imports(target), globs(target), callers(target)
    taken = set(target.relative.values())
    blob, records = bytearray(), []
    for role, (source, token, starts) in BODIES.items():
        for start in starts:
            native = target.body(start)
            hits = [f for f in functions(out / source, token) if len(f[2]) == len(native)
                    and compare(f[2], native, [r for r, _, _ in f[3]])["relocation_qualified"]]
            require(hits and len({h[2] for h in hits}) == 1, (role, hex(start), len(hits)))
            obj, symbol, body, fields = hits[0]
            relocs = [r for r, _, _ in fields]
            comparison = compare(body, native, relocs)
            if relocs:
                mutations(target, start, body, native, relocs)
            links = bind(target, plt, glob, start, native, obj, fields)
            at = blob.find(body)
            if at < 0:
                at = len(blob)
                blob += body
            owned = only_apply_block(found, taken, start)
            records.append(dict(
                role=role, probe=source, symbol=symbol, start=start, end=start + len(native),
                target_body_sha256=sha(native), source_offset=at, source_length=len(body), source_body_sha256=sha(body),
                relocations=relocs, links=links, comparison=comparison,
                direct_callers=[hex(c) for c in sorted(found.get(start, ()))], only_apply_block=owned))
            print(role, hex(start), len(native), "%d/%d" % (comparison["equal_non_relocation_bytes"],
                  comparison["non_relocation_bytes"]), len(links), "bound", "apply_block only" if owned else "shared")
    print(len(records), "bodies", sum(r["end"] - r["start"] for r in records), "bytes")
    result = dict(target_sha256=sha(target.data), records=records, controls=controls(out, target))
    for name, data in (("bodies.bin", bytes(blob)), ("compiled.json", (json.dumps(result, indent=1) + "\n").encode())):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    dest = args.out.resolve()
    rustc(dest)
    audit(dest, args.write)
