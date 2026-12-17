"""Rebuild the nine TCP reporter functions from the linked Rust object set."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-registry-keys"))
from replay import SHA256, Units, image, require, sha, stable

# The two calls in the #115 reporter select the small and large sorts.
INSERT, MAIN, DRIFT, QUICK = 0x4768f00, 0x476c990, 0x4787550, 0x476ccf0
PIVOT, SMALL, FOUR, EIGHT = 0x47678b0, 0x4769010, 0x4768060, 0x47689b0
ENDPOINT = 0x4781f10
NAMES = {
    INSERT: "insertion_sort_shift_left", MAIN: "driftsort_main", DRIFT: "5drift4sort",
    QUICK: "9quicksort9quicksort", PIVOT: "11median3_rec", SMALL: "small_sort_general_with_scratch",
    FOUR: "sort4_stable", EIGHT: "sort8_stable", ENDPOINT: "RegistryKey$GT$9serialize",
}
# GOT slots and resolved function starts. The heap slots recur in the
# registry-key replay, and the sort wrapper also has a prior placement.
GOT = {
    "_rjem_malloc": (0x64df480, 0x6355830),
    "_rjem_sdallocx": (0x64df4a0, 0x635de30),
    "12handle_error": (0x64df498, 0x141e264),
    "panic_on_ord_violation": (0x64dfb58, 0x1686060),
    "9panic_fmt": (0x64df6b8, 0x1680e80),
    "slice_index_fail": (0x64df570, 0x16817e0),
    "9quicksort9quicksort": (0x64eb180, QUICK),
}
DIRECT = {
    "format_escaped_str_contents": 0x4778320,
    "Ipv4Addr": 0x4772bc0,
    "do_reserve_and_handle": 0x4787e90,
}
COPY = 0x64df508
UNWIND = 0x63f0a50
LITERALS = {
    struct.pack("<QQ", 1 << 63, 1 << 63): 0x4559c0,
    b"mid > len": 0x7e1425, b"In": 0x7e1c01, b"Out": 0x7e1c03,
    "".join(f"{i:02}" for i in range(100)).encode(): 0x7e1b20,
}
LOCATIONS = {(77, 31): 0x6496500, (71, 23): 0x6496518}
SYSPATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/slice/sort/stable/quicksort.rs"


def edge(im, address, op):
    data = im.read(address, len(op) + 4)
    require(data.startswith(op), hex(address))
    return address + len(data) + struct.unpack("<i", data[-4:])[0]


def roots(im, relative, units):
    require(relative[0x6497428 + 24] == 0x4781880, "traffic poll")
    require(edge(im, 0x4781deb, b"\xe8") == INSERT, "small path")
    require(relative[edge(im, 0x4781dfa, b"\xff\x15")] == MAIN, "large path")
    for caller in [0x477761f, 0x47777cc, 0x4776e3f, 0x47770c4]:
        require(edge(im, caller, b"\xe8") == ENDPOINT, "endpoint caller")
    require(edge(im, 0x4772dd8, b"\xe8") == DIRECT["format_escaped_str_contents"], "escaper")
    found = {}
    for addr, tag in NAMES.items():
        matches = [(o, n, s) for o in units.group for n, s, v, z, k in o.symbols
                   if tag in n and s and v == 0 and k == 2 and z == len(o.data[s])]
        require(len(matches) == 1, f"nonunique {tag}")
        obj, name, sec = matches[0]
        size = len(obj.data[sec])
        require(im.exact_fde(addr) == (addr, addr + size), f"extent {tag}")
        found[addr] = (obj, name, sec, obj.data[sec])
    poll, = (n for n in units.all if "4logs14traffic_logger28" in n and n.startswith("_ZN9net_utils"))
    caller = units.func(None, (poll, "", 0, 0, 0))
    for addr in (INSERT, MAIN):
        offsets = [off for off, _, _, sym in caller[0].rela(caller[2]) if NAMES[addr] in sym[0]]
        off, = offsets
        require(units.child(caller, off, NAMES[addr]) == found[addr], "compiler dispatch")
    return found


def constant(im, rel, units, obj, sym):
    provider, section, at = units.data(obj, sym)
    data = provider.data[section][at:]
    for source, dest in LITERALS.items():
        if data.startswith(source):
            require(im.read(dest, len(source)) == source, "literal")
            return dest
    # Full Rust location object, including the object-side filename relocation.
    off, kind, extra, filename = next(f for f in provider.rela(section) if f[0] == at)
    require(kind == 1 and off == at, "filename pointer")
    owner, name, pos = units.data(provider, filename)
    require(owner.data[name][pos+extra:pos+extra+len(SYSPATH)] == SYSPATH, "filename")
    size, line, col = struct.unpack_from("<QII", data, 8)
    dest = LOCATIONS[line, col]
    require(size == len(SYSPATH) and im.read(rel[dest], size) == SYSPATH, "source file")
    require(im.read(dest + 8, 16) == data[8:24], "source coordinates")
    return dest


def bind(im, rel, units, funcs, obj, kind, sym):
    name = sym[0]
    if kind == 2:
        return constant(im, rel, units, obj, sym)
    if kind == 9:
        if name == "memcpy":
            require(im.imports[COPY] == name, "memcpy JUMP_SLOT")
            return COPY
        (slot, target), = (v for k, v in GOT.items() if k in name)
        require(rel[slot] == target, "GOT destination")
        im.exact_fde(target)
        if target == QUICK:
            require(units.func(obj, sym) == funcs[target], "quicksort callee")
        return slot
    require(kind == 4, f"relocation type {kind}")
    if name == "_Unwind_Resume":
        slot = edge(im, UNWIND, b"\xff\x25")
        require(im.imports[slot] == name, "unwind PLT")
        return UNWIND
    for tag, dest in DIRECT.items():
        if tag in name:
            im.exact_fde(dest)
            return dest
    child = units.func(obj, sym)
    dest, = (a for a, fn in funcs.items() if fn == child)
    return dest


def compare(directory):
    im, units = image(), Units(directory, "tcp-reports")
    rel = im.relative()
    funcs = roots(im, rel, units)
    compiler, placed, records = bytearray(), bytearray(), []
    for addr, (obj, symbol, sec, source) in funcs.items():
        code = bytearray(source)
        fields, touched = [], set()
        for off, kind, addend, sym in obj.rela(sec):
            require(addend == -4 and source[off:off+4] == bytes(4), "unexpected RELA")
            require(touched.isdisjoint(range(off, off+4)), "overlapping relocation")
            touched.update(range(off, off+4))
            dest = bind(im, rel, units, funcs, obj, kind, sym)
            struct.pack_into("<i", code, off, dest + addend - (addr + off))
            fields.append(dict(offset=off, kind=kind, addend=addend, symbol=stable(sym[0]), destination=dest))
        expected = im.read(addr, len(code))
        require(code == expected, f"comparison {addr:#x}")
        for f in fields:
            bad = code.copy()
            struct.pack_into("<i", bad, f["offset"], f["destination"] + 8 + f["addend"] - addr - f["offset"])
            require(bad != expected, "shifted field accepted")
        for i in range(len(code)):
            code[i] ^= 1
            require(code != expected, "byte mutation accepted")
            code[i] ^= 1
        uid = {INSERT: "node115-tcp-4768f00", MAIN: "node115-coll-w12-476c990",
               ENDPOINT: "node115-tcp-reports-4781f10"}.get(addr, f"node115-traffic-order-{addr:x}")
        record = dict(id=uid, start=addr, end=addr+len(code), length=len(code), symbol=stable(symbol),
                      offset=len(placed), sha256=sha(code), unlinked_sha256=sha(source),
                      before_raw_equal_bytes=sum(a == b for a,b in zip(source, expected, strict=True)),
                      fields=fields, component="transport" if addr in (INSERT, ENDPOINT) else "foundation")
        if addr != ENDPOINT:
            record["dependency"] = "rust-core"
        compiler.extend(source)
        placed.extend(code)
        records.append(record)
        print(hex(addr), record["before_raw_equal_bytes"], "->", len(code), "bytes", len(fields), "fields", sha(code))
    require(len(placed) == 8656 and sum(len(r["fields"]) for r in records) == 74, "totals")
    report = dict(target_sha256=SHA256, source_sha256=sha(compiler), linked_sha256=sha(placed), records=records)
    return {"compiler-code.bin": bytes(compiler), "linked-code.bin": bytes(placed),
            "linked-comparison.json": (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--output", type=Path, help="write a new comparison in an empty directory")
    args = parser.parse_args()
    for name, body in compare(args.directory).items():
        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
            with (args.output/name).open("xb") as f:
                f.write(body)
        else:
            require((HERE/name).read_bytes() == body, name)
        print(sha(body), name)
