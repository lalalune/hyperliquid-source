"""Static RE-009 comparison of the detached maintenance thread that apply_block's periodic path starts in #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[2] / "research/work-items"
SPEC = importlib.util.spec_from_file_location("outcome", ITEMS / "RE-009-node115-abci-round-outcome-map/record.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
from dispatch import LocalData, Target, compare, imports, require, sha

PROBE = HERE / "probe"
CLOSURE_DROP = "drop_in_place$LT$std..thread..lifecycle..spawn_unchecked$LT$engine..spawn..start.."
PACKET_DROP = "drop_in_place$LT$alloc..sync..ArcInner$LT$std..thread..lifecycle..Packet$LT$$LP$$RP$$GT$"
# role: (symbol token, #115 bodies)
ROLES = {
    "spawn": ("3std6thread9lifecycle15spawn_unchecked17h", (0x2D46820, 0x56141F0, 0x56150D0)),
    "packet_drop": (PACKET_DROP, (0x2E05B40, 0x15C0400, 0x56438E0)),
    "thread_main": ("FnOnce40call_once$u7b$$u7b$vtable.shim$u7d$$u7d$17h", (0x2DD4F10, 0x561F970, 0x5620120)),
    "closure_drop": (CLOSURE_DROP, (0x2DEFF30, 0x2DF41C0, 0x562DE30)),
}
CODE = {
    **{a: "3std2io5Write9write_fmt17h" for a in (0x14C1F30, 0x22F30D0, 0x57D0B70)},
    **{a: "drop_in_place$LT$core..result..Result$LT$$LP$$RP$$C$alloc..boxed..Box$LT$dyn$u20$core..any..Any" for a in (0x15BA290, 0x2DDDFB0, 0x56266A0)},
    **{a: "drop_in_place$LT$core..cell..UnsafeCell$LT$core..option..Option$LT$core..result..Result$LT$$LP$$RP$" for a in (0x15BBF70, 0x2DE92A0, 0x562BE50)},
    **{a: "drop_in_place$LT$std..io..error..Error$GT$17h" for a in (0x15BE1A0, 0x2DF7230, 0x5631740)},
    **{a: "drop_in_place$LT$std..thread..lifecycle..ThreadInit$GT$17h" for a in (0x2DFBEC0, 0x5638500)},
    **{a: "drop_in_place$LT$std..thread..spawnhook..ChildSpawnHooks$GT$17h" for a in (0x2DFD590, 0x5639290)},
    0x5C74B90: "13drop_in_placeNtNtNtCsjrHSEGnQ3l9_3std2io5error5Error", 0x5C81950: "3std3sys3env4unix6getenv",
    0x5C82D40: "9ScopeData8overflow", 0x5CA4480: "8ThreadId3new9exhausted",
}
ARC = "4sync16Arc$LT$T$C$A$GT$9drop_slow17h"
MAIN = "9backtrace28__rust_begin_short_backtrace17h"
# GOT slot: (#115 destination, symbol token)
GOT = {
    0x64DF480: (0x6355830, "_rjem_malloc"), 0x64DF4A0: (0x635DE30, "_rjem_sdallocx"),
    0x64DF490: (0x141E251, "18handle_alloc_error"), 0x64DF4C0: (0x1680CAB, "16panic_in_cleanup"),
    0x64DFCA8: (0x16815E0, "8converts9from_utf8"), 0x64DFE58: (0x5C98B40, "6thread5InnerNtNt"), 0x64DFE60: (0x5BC2A80, ARC),
    0x64DFE88: (0x5BB19F0, "20___rust_panic_cleanup"), 0x64DFE90: (0x6500090, "18GLOBAL_PANIC_COUNT"),
    0x64E02E8: (0x5C9B050, "7process5abort"), 0x64E0A30: (0x167E030, "19from_bytes_with_nul"), 0x64E1560: (0x64FFFB0, "15spawn_unchecked03MIN"),
    0x64E1568: (0x5CA5760, "18thread_name_string"), 0x64E1578: (0x5C9EE90, "15run_spawn_hooks"), 0x64E1580: (0x5C87B50, "6Thread3new"),
    0x64E1588: (0x5BC24B0, ARC), 0x64E6EC8: (0x457C3F0, ARC), 0x64E7288: (0x5A8BD70, ARC), 0x64E7410: (0x5A8F070, ARC),
    0x64E8698: (0x4D99160, MAIN), 0x64E86A0: (0x4D98C40, MAIN), 0x64EB2A8: (0x4D98C40, MAIN), 0x64EB2D8: (0x4D99160, MAIN),
}
IMPORTED = {"malloc", "syscall"}
COUNTER, PANIC_COUNT = 0x6500050, -1120
VTABLES = {0x6451280: (0x2DEFF30, 0x2DD4F10), 0x64AA788: (0x562DE30, 0x561F970), 0x64AA7C8: (0x562DE30, 0x5620120)}
NUL_NAME = 0x64C2FB8
# Windows of another packet. They are compared here to bind the calls, and are listed apart from this packet's records.
REGISTERED = {0x2DEFF30, 0x2DF41C0}


def rustc(out, sources=PROBE):
    """Two libraries, then a linked static library for a position-independent executable."""
    shutil.rmtree(out, ignore_errors=True)
    (out / "thread").mkdir(parents=True)
    for name, flags in (("up", ["-Ccodegen-units=16"]), ("engine", ["-Ccodegen-units=2", "--extern", "up=%s" % (out / "libup.rlib")])):
        subprocess.run([*base.BASE, "--crate-type=rlib", "--crate-name", name, *flags, "-o", out / ("lib%s.rlib" % name),
                        sources / (name + ".rs")], cwd=base.ROOT, check=True)
    subprocess.run([*base.BASE, "-Clto=thin", "-Ccodegen-units=4", "-Crelocation-model=pie", "-Csave-temps", "--crate-type=staticlib",
                    "-L", out, "--extern", "engine=%s" % (out / "libengine.rlib"), "--out-dir", out / "thread", sources / "thread.rs"],
                   cwd=base.ROOT, check=True)


def read_object(path):
    obj = LocalData(path.read_bytes())
    strings = obj.read(obj.links(obj.symtab)[0])
    obj.names = [strings[o:strings.index(0, o)].decode() for o, *_ in obj.symbols]
    return obj


def fields(obj, index):
    """Relocations against one section: offset, kind, addend, symbol name, section index and value."""
    out = []
    for i, section in enumerate(obj.secs):
        if section["type"] == 4 and obj.links(i) == (obj.symtab, index):
            for pos, info, add in struct.iter_unpack("<QQq", obj.read(i)):
                _, _, _, at, value, _ = obj.symbols[info >> 32]
                name = obj.names[info >> 32] or obj.secs[at]["name"]
                out.append((pos, info & 0xFFFFFFFF, add, name, at, value))
    return sorted(out)


def functions(objects):
    """Every compiled function: object, symbol, body and relocations."""
    for obj in objects:
        for (_, info, _, index, value, size), name in zip(obj.symbols, obj.names):
            if info & 15 == 2 and size and index < len(obj.secs):
                require(value == 0 and size == obj.secs[index]["size"], name)
                yield obj, name, obj.read(index), fields(obj, index)


def rows(relocs):
    """Comparison rows. A thread-local field also names its #115 offset, which the comparator then checks."""
    return [dict(offset=p, width=4, kind=k, addend=a, **({"tls_offset": PANIC_COUNT} if k == 23 else {})) for p, k, a, *_ in relocs]


def qualifies(body, native, relocs):
    if len(body) != len(native) or any(k not in (2, 4, 9, 23) for _, k, *_ in relocs):
        return False
    try:
        return compare(body, native, rows(relocs))["relocation_qualified"]
    except SystemExit:
        return False
    except Exception as error:
        require("TPOFF32" in str(error), str(error))
        return False


def data(objects, obj, name, index, value):
    """Follow a constant to its definition. ThinLTO leaves promoted ones undefined in the using object."""
    if index:
        return obj, index, value
    found = [(o, s[3], s[4]) for o in objects for s, n in zip(o.symbols, o.names) if n == name and 0 < s[3] < len(o.secs)]
    require(len(found) == 1, name)
    return found[0]


def stable(symbol):
    return symbol.split(".llvm.")[0]


def bind_constant(target, objects, unit, field, va):
    """Compare a constant and everything it points to with #115."""
    obj, index, value = data(objects, unit[0], *field[3:])
    inner = {p - value: f for p, *f in fields(obj, index) if p >= value}
    raw = obj.read(index)[value:]
    if va in VTABLES:
        drop, main = VTABLES[va]
        require(raw[:32] == target.read(va, 32) == struct.pack("<QQQQ", 0, 0x38, 8, 0), hex(va))
        require(CLOSURE_DROP in inner[0][2] and ROLES["thread_main"][0] in inner[24][2], inner)
        require((target.relative[va], target.relative[va + 24]) == (drop, main), hex(va))
        return dict(vtable=[hex(drop), hex(main)])
    if va == NUL_NAME:
        size = struct.unpack_from("<Q", raw, 8)[0]
        require(raw[:24] == target.read(va, 24) and set(inner) == {0}, hex(va))
        _, add, _, at, start = inner[0]
        text = obj.read(at)[start + add:start + add + size]
        require(text == target.read(target.relative[va], size) and len(text) == size, hex(va))
        return dict(constant=text.decode())
    require(raw and not inner and raw == target.read(va, len(raw)), (hex(va), raw[:80]))
    return dict(constant=raw.decode())


def bind(target, plt, glob, objects, start, unit):
    """Resolve each field to its #115 destination and check what is there."""
    native, owner = target.body(start), {a: token for token, starts in ROLES.values() for a in starts}
    links = []
    for field in unit[3]:
        pos, kind, add, ref, *_ = field
        value = int.from_bytes(native[pos:pos + 4], "little", signed=True)
        row = dict(offset=pos, kind=kind, source_symbol=stable(ref))
        if kind == 23:
            require("LOCAL_PANIC_COUNT" in ref and value == PANIC_COUNT + add, row)
            links.append(dict(row, thread_offset=value))
            continue
        va = start + pos - add + value
        row["effective_va"] = hex(va)
        if kind == 9 and va in GOT:
            dest, token = GOT[va]
            require(target.relative[va] == dest and token in ref, row)
            row["destination"] = hex(dest)
        elif kind == 9:
            require(ref in IMPORTED and glob[va] == ref, row)
            row["import"] = ref
        elif va in owner or va in CODE:
            require((owner.get(va) or CODE[va]) in ref, row)
            same = [u for u in functions(objects) if u[1] == ref or ref == ".text." + u[1]]
            row["callee_body_equal"] = any(qualifies(u[2], target.body(va), u[3]) for u in same) if same else None
        elif kind == 2 and va == COUNTER:
            require("8ThreadId3new7COUNTER" in ref, row)
        elif kind == 2:
            row.update(bind_constant(target, objects, unit, field, va))
        else:
            require(ref == "_Unwind_Resume" and plt[va] == ref, row)
        links.append(row)
    return links


def load(out):
    return [read_object(p) for p in sorted((out / "thread").glob("*.rcgu.o"))]


def controls(out, target):
    made = []
    for label, name, old, new, role in (
            ("flag not captured", "engine", "maintain(shared, flag));\n    }\n    #[inline(never)]\n    pub fn two", "maintain(shared, true));\n    }\n    #[inline(never)]\n    pub fn two", "spawn"),
            ("thread returns a number", "engine", "move || maintain(shared, flag)", "move || { maintain(shared, flag); 7u64 }", "thread_main"),
            ("no other user of an optional string", "engine", "Box::new(c) }", "drop(c); Box::new(0u8) }", "spawn"),
            ("no trait object of an I/O error", "engine", "Box::new(e) }", "drop(e); Box::new(std::fmt::Error) }", "packet_drop")):
        folder = out / "control"
        shutil.rmtree(folder, ignore_errors=True)
        (folder / "probe").mkdir(parents=True)
        for path in sorted(PROBE.glob("*.rs")):
            text = path.read_text()
            if path.stem == name:
                require(text.count(old) == 1, label)
                text = text.replace(old, new)
            (folder / "probe" / path.name).write_text(text)
        rustc(folder / "out", folder / "probe")
        token, starts = ROLES[role]
        every = list(functions(load(folder / "out")))
        sizes = sorted({len(u[2]) for u in every if token in u[1]})
        native = target.body(starts[0])
        require(sizes and not any(qualifies(u[2], native, u[3]) for u in every), label)
        made.append(dict(control=label, start=hex(starts[0]), native_bytes=len(native), body_bytes=sizes))
        print("rejected", made[-1])
    return made


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    plt, glob, found, objects = imports(target), base.globs(target), base.callers(target), load(out)
    every = list(functions(objects))
    blob, records = bytearray(), []
    for role, (token, starts) in ROLES.items():
        for start in starts:
            native = target.body(start)
            hits = {u[2]: u for u in every if token in u[1] and qualifies(u[2], native, u[3])}
            require(len(hits) == 1, (role, hex(start), len(hits)))
            unit, = hits.values()
            body, relocs = unit[2], rows(unit[3])
            result = compare(body, native, relocs)
            links = bind(target, plt, glob, objects, start, unit)
            at = blob.find(body)
            if at < 0:
                at = len(blob)
                blob += body
            records.append(dict(role=role, symbol=stable(unit[1]), start=start, end=start + len(native), target_body_sha256=sha(native),
                                source_offset=at, source_length=len(body), source_body_sha256=sha(body), relocations=relocs, links=links,
                                comparison=result, direct_callers=[hex(c) for c in sorted(found.get(start, ()))]))
            print(role, hex(start), len(native), "%d/%d" % (result["equal_non_relocation_bytes"], result["non_relocation_bytes"]),
                  len(links), "bound", "callers", records[-1]["direct_callers"])
    print(len(records), "bodies", sum(r["end"] - r["start"] for r in records), "bytes")
    result = dict(target_sha256=sha(target.data), records=[r for r in records if r["start"] not in REGISTERED],
                  already_registered=[r for r in records if r["start"] in REGISTERED], controls=controls(out, target))
    for name, content in (("bodies.bin", bytes(blob)), ("compiled.json", (json.dumps(result, indent=1) + "\n").encode())):
        if write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, name)
        print(name, sha(content))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    dest = args.out.resolve()
    rustc(dest)
    audit(dest, args.write)
