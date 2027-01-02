"""Compare the locked tuple readers and walk their references in node #115."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path[:0] = ["tools", "research/work-items/RE-002-clap-width-013"]
from byte_progress import compare, digest
from compare import relocations
from elf_index import sections
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node").read_bytes()
if not (digest(node) == SHA):
    raise AssertionError()
frames = {r["start"]: r for r in eh_frame_records(node)[1]}
secs = {s["name"]: s for s in sections(node)}
cases = [(0x27d5c00, 0x18f56d0, 0x1816470), (0x37b2db0, 0x3183510, 0x2f9de60)]


def read(a, n, name=".text"):
    s = secs[name]
    p = a - s["address"]
    if not (0 <= p <= s["size"] - n):
        raise AssertionError()
    p += s["offset"]
    return node[p:p+n]


def ref(a, offset):
    p = a + offset
    return p + 4 + struct.unpack("<i", read(p, 4))[0]


rd = secs[".rela.dyn"]
slots = {p: v for p, k, v in struct.iter_unpack("<QQq", read(rd["address"], rd["size"], ".rela.dyn")) if k == 8}


def owner(o, label):
    if o.get_section_by_name(label) is not None:
        return o
    sym, = o.get_section_by_name(".symtab").get_symbol_by_name(label)
    if sym["st_shndx"] == "SHN_UNDEF":
        return definitions[label]
    return o


def section(o, label):
    o = owner(o, label)
    sec = o.get_section_by_name(label)
    if sec is None:
        sym, = o.get_section_by_name(".symtab").get_symbol_by_name(label)
        sec = o.get_section(sym["st_shndx"])
        if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size):
            raise AssertionError()
    return sec


def constant(o, name):
    o = owner(o, name)
    sec = o.get_section_by_name(name)
    if sec is not None:
        return sec.data()
    sym, = o.get_section_by_name(".symtab").get_symbol_by_name(name)
    p = sym["st_value"]
    return o.get_section(sym["st_shndx"]).data()[p:p+sym["st_size"]]


def extract(pair):
    o, sym = pair
    sec = o.get_section(sym["st_shndx"])
    if not (sec["sh_flags"] & 4 and not sym["st_value"] and sym["st_size"] == sec.data_size):
        raise AssertionError()
    return sec.data(), list(relocations(o, sec.name))


def unwind(o, name, a, size):
    f = frames[a]
    if not (f["end"] == a + size):
        raise AssertionError()
    tab = ".gcc_except_table." + name
    lsda = o.get_section_by_name(tab).data()
    if not (not o.get_section_by_name(".rela" + tab)):
        raise AssertionError()
    if not (lsda == read(f["lsda"], len(lsda), ".gcc_except_table")):
        raise AssertionError()
    rel = {r["symbol"]: r["offset"] for r in relocations(o, ".eh_frame")}
    p = rel[".text." + name]
    if not (rel[tab] == p + 9):
        raise AssertionError()
    raw = o.get_section_by_name(".eh_frame").data()
    if not (struct.unpack_from("<IB", raw, p+4) == (size, 4)):
        raise AssertionError()
    cfi = raw[p+13:p-4+struct.unpack_from("<I", raw, p-8)[0]]
    pos = f["fde"]
    n = int.from_bytes(read(pos, 4, ".eh_frame"), "little") + 4
    target = read(pos, n, ".eh_frame")
    if not (target[16] == 4 and cfi.rstrip(b"\0") == target[21:].rstrip(b"\0")):
        raise AssertionError()
    return dict(frame=f, cfi=cfi.hex(), lsda=lsda.hex())


def nonzero(a, pair, funcs):
    o, _ = pair
    _, (literal, tail) = extract(pair)
    if not ((literal["offset"], tail["offset"]) == (3, 13)):
        raise AssertionError()
    string = ref(a, 3)
    if not (section(o, literal["symbol"]).data() == read(string, 11, ".rodata") == b"Unvalidated"):
        raise AssertionError()
    wrapper = ref(a, 13)
    if not (frames[wrapper]["end"] - wrapper == 759 and read(wrapper+678, 1) == b"\xe8"):
        raise AssertionError()
    ext = ref(wrapper, 679)
    if not (frames[ext]["end"] - ext == 291):
        raise AssertionError()
    table = ref(ext, 206)
    formatter = slots[table+24]
    if not (frames[formatter]["end"] - formatter == 25):
        raise AssertionError()
    if not (ref(formatter, 14) == 0x9451ad and read(0x9451ad, 13, ".rodata") == b"a nonzero u32"):
        raise AssertionError()
    return dict(string=hex(string), wrapper=hex(wrapper), target_length=759,
                compiler_length=funcs[tail["symbol"]][1]["st_size"], extension=hex(ext),
                expected_table=hex(table), formatter=hex(formatter), expected="a nonzero u32")


def data(o, r, p, a, funcs):
    o = owner(o, r["symbol"])
    sec = section(o, r["symbol"])
    blob = sec.data()
    links = list(relocations(o, sec.name))
    if sec.name.startswith(".rodata."):
        if not (len(links) == 243 and blob == bytes(972)):
            raise AssertionError()
        for i, entry in enumerate(links):
            if not ((entry["kind"], entry["offset"], entry["symbol"]) == (2, 4*i, ".text."+r["symbol"][8:])):
                raise AssertionError()
            dest = a + entry["addend"] - 4*i
            if not (p + struct.unpack("<i", read(p+4*i, 4, ".rodata"))[0] == dest):
                raise AssertionError()
            if not (a <= dest + (900 if i >= 225 else 0) < a + 2365):
                raise AssertionError()
        return dict(table_sha256=digest(read(p, 972, ".rodata")), checked_entries=243)
    link, = links
    if not (link["kind"] == 1):
        raise AssertionError()
    raw = read(p, len(blob), ".data.rel.ro")
    if link["offset"] == 24:
        if not (raw == blob and not link["addend"]):
            raise AssertionError()
        fmt = slots[p+24]
        pair = funcs[link["symbol"]]
        code, rel = extract(pair)
        if not (len(code) == frames[fmt]["end"] - fmt == 25):
            raise AssertionError()
        if not (compare(code, read(fmt, 25), rel)["relocation_qualified"]):
            raise AssertionError()
        lit = ref(fmt, 14)
        if not (section(pair[0], rel[0]["symbol"]).data() == read(lit, 17, ".rodata") == b"a tuple of size 2"):
            raise AssertionError()
        return dict(formatter=hex(fmt), literal=hex(lit), expectation="a tuple of size 2")
    if not (link["offset"] == 0):
        raise AssertionError()
    pos = link["addend"]
    n = int.from_bytes(blob[8:16], "little")
    obj = constant(o, link["symbol"])[pos:pos+n]
    value = read(slots[p], int.from_bytes(raw[8:16], "little"), ".rodata")
    if n == 27:
        if not (blob == raw and value == obj == b"failed to fill whole buffer"):
            raise AssertionError()
        return dict(error=value.decode())
    suffix = b"src/de/value.rs" if frames[a]["end"] - a == 457 else b"src/decode.rs"
    if not (obj.endswith(suffix) and value.endswith(suffix) and obj != value and blob[16:] == raw[16:]):
        raise AssertionError()
    line, col = struct.unpack("<II", raw[16:])
    return dict(path_suffix=suffix.decode(), line=line, column=col, target_path_hash=digest(value))


def measure(a, pair, funcs):
    o, sym = pair
    code, rel = extract(pair)
    size = len(code)
    target = read(a, size)
    result = compare(code, target, rel)
    if not (result["relocation_qualified"] and not result["raw_equal"]):
        raise AssertionError()
    flip = bytearray(code)
    flip[1605 if size == 2365 else 0] ^= 1
    if not (not compare(flip, target, rel)["relocation_qualified"]):
        raise AssertionError()
    if not (not compare(code, read(a+1, size), rel)["relocation_qualified"]):
        raise AssertionError()
    for r in rel:
        i, k = r["offset"], r["kind"]
        if not (k in (2, 4, 9) and code[i:i+4] == bytes(4)):
            raise AssertionError()
        p = ref(a, i) - 4 - r["addend"]
        r["symbol_base_or_slot"] = hex(p)
        if k == 2:
            r.update(data(o, r, p, a, funcs))
            continue
        dest = slots[p] if k == 9 else p
        r["destination"] = hex(dest)
        label = r["symbol"].removeprefix(".text.")
        if label in funcs:
            helper = funcs[label]
            b, rs = extract(helper)
            if not (frames[dest]["end"] == dest+len(b)):
                raise AssertionError()
            diff = compare(b, read(dest, len(b)), rs)
            bad = diff["non_relocation_difference_offsets"]
            if not (bad == {0x30273d0: [26, 27], 0x3000e90: [32, 33]}.get(dest, [])):
                raise AssertionError()
            r["helper_fixed_differences"] = bad
            if bad:
                j = bad[0]-1
                if not (b[j:j+3] == bytes.fromhex("488b7f")):
                    raise AssertionError()
                if not (read(dest+j, 3) == bytes.fromhex("4883c7")):
                    raise AssertionError()
                if not (ref(dest, j+5) == 0x3025e80):
                    raise AssertionError()
            r.update(helper_bytes=len(b), helper_fixed=diff["non_relocation_bytes"],
                     helper_hash=digest(b), helper_raw=diff["raw_equal_bytes"])
            if size == 2365 and i == 1298:
                r["newtype"] = nonzero(dest, helper, funcs)
        else:
            if not (label == "_Unwind_Resume" or label == "_rjem_sdallocx" or "core" in label):
                raise AssertionError()
            r["external"] = True
    return dict(start=a, end=a+size, symbol=sym.name, source_body_sha256=digest(code),
                target_body_sha256=digest(target), relocations=rel, **result, **unwind(o, sym.name, a, size))


def trial(path, positive):
    with ExitStack() as handles:
        files = sorted(path.glob("x86_64-unknown-linux-gnu/release/deps/*anyinner_lib*.rcgu.o.rcgu.o"))
        objs = [ELFFile(handles.enter_context(f.open("rb"))) for f in files]
        global definitions
        definitions = {s.name: o for o in objs for s in o.get_section_by_name(".symtab").iter_symbols()
                       if s["st_shndx"] != "SHN_UNDEF" and s["st_info"]["bind"] != "STB_LOCAL"}
        funcs = {s.name: (o, s) for o in objs for s in o.get_section_by_name(".symtab").iter_symbols()
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
        reader, = [v for k, v in funcs.items() if "any_inner" in k and v[1]["st_size"] == 2365]
        body, rel = extract(reader)
        visitor = funcs[next(r["symbol"] for r in rel if r["offset"] == 1192).removeprefix(".text.")]
        child, mask = extract(visitor)
        rows = []
        for caller, a, b in cases:
            if not positive:
                ctrl = compare(body, read(a, len(body)), rel)
                if not (ctrl["non_relocation_difference_offsets"] == [i for i in range(1605, 1633) if i != 1617]):
                    raise AssertionError()
                ctrl.update(symbol=reader[1].name, source_body_sha256=digest(body),
                            visitor_extent=len(child), visitor_hash=digest(child))
                if len(child) == 457:
                    ctrl["visitor"] = compare(child, read(b, 457), mask)
                    if not (ctrl["visitor"]["non_relocation_difference_offsets"] == list(range(336, 361))):
                        raise AssertionError()
                rows.append(ctrl)
                continue
            if not (frames[caller]["end"] == caller+630 and read(caller+171, 1) == b"\xe8"):
                raise AssertionError()
            if not (ref(caller, 172) == a and ref(a, 1192) == b):
                raise AssertionError()
            parent = measure(a, reader, funcs)
            parent.update(caller=hex(caller), source_offset=0)
            helper = measure(b, visitor, funcs)
            helper.update(caller=hex(a), source_offset=len(body))
            rows.append((parent, helper))
        return body+child, rows


def main():
    plus, minus = [trial(Path(f"work/tuple-{mode}-a"), mode == "nz") for mode in ("nz", "plain")]
    if not (len(minus[0]) == len(plus[0]) == 2822):
        raise AssertionError()
    if not (plus == trial(Path("work/tuple-nz-b"), True)):
        raise AssertionError()
    if not (minus == trial(Path("work/tuple-plain-b"), False)):
        raise AssertionError()
    code, pairs = plus
    records = []
    for (row, visitor), ctrl in zip(pairs, minus[1]):
        row.update(control=ctrl, visitor=visitor)
        records.append(row)
        for x in (row, visitor):
            print(hex(x["start"]), x["bytes"], "raw", x["raw_equal_bytes"], "fixed",
                  x["non_relocation_bytes"], "relocations", len(x["relocations"]),
                  "helper comparisons", sum("helper_bytes" in r for r in x["relocations"]))
        print("u32 control", ctrl["raw_equal_bytes"], "raw, 27 fixed differences. Visitor extent", ctrl["visitor_extent"])
    doc = dict(target_sha256=SHA, records=records)
    output = (json.dumps(doc, indent=2)+"\n").encode()
    for name, value in (("bodies.bin", code), ("records.json", output)):
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_bytes(value)
        else:
            if not (not sys.argv[1:] and (HERE/name).read_bytes() == value):
                raise AssertionError()
        print(digest(value), name)


if __name__ == "__main__":
    main()
