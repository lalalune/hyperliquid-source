"""Issue #3909. Bind the real AwsName formatter and parser through #115 data."""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[1]
PARENT = runpy.run_path(str(HERE.parent / "verify.py"))
ROOT, digest, require = (PARENT[k] for k in ("ROOT", "digest", "require"))
DISPLAY, PARSE = 0x1774E60, 0x1775500
TABLES = (0x63F8788, 0x6410CE8)
PAD = "_RNvMsa_NtCsgEmfK2I1SDS_4core3fmtNtB5_9Formatter3pad"


def table_entries(base, storage, names, read, links):
    require(len(names) == len(set(names)) == 79, "name count")
    require(len(storage) == 79*16 and storage == read(base, 79*16), "table storage")
    result = []
    for i, name in enumerate(names):
        slot = base+16*i
        ptr, length = struct.unpack_from("<QQ", storage, 16*i)
        require(not ptr and length == len(name) and slot+8 not in links, "descriptor")
        target = links[slot]
        require(read(target, length) == name, "name spelling")
        result.append(target)
    return result


def jump_table(base, offsets, size):
    require(all(0 <= o < size for o in offsets), "jump outside body")
    return b"".join(struct.pack("<i", base+o) for o in offsets)


def place(raw, start, fields):
    result = bytearray(raw)
    end = 0
    for off, kind, add, dest in fields:
        require(end <= off <= len(raw)-4 and raw[off:off+4] == bytes(4), "field")
        require(kind in (2, 9) and add == -4, "relocation")
        struct.pack_into("<i", result, off, dest+add-start-off)
        end = off+4
    return bytes(result)


def compare(deps):
    image = PARENT["ELF"].read_bytes()
    frames, sec, links = PARENT["index"](image)
    prior = runpy.run_path(str(ITEMS / "RE-001-node115-l1map-pairs/rebuild.py"))
    unwind = runpy.run_path(str(ITEMS / "RE-015-node115-constants-json-default-order/verify.py"))
    def read(va, length):
        return prior["read_va"](image, va, length)

    found = {}
    for path in deps.glob("name_probe-*.o"):
        if not any(k in path.name for k in (".global_constants-", ".name_probe.")):
            continue
        obj = prior["NAME"]["Object"](path.read_bytes())
        for sym in obj.syms:
            if not sym[2] or not sym[4]:
                continue
            for key, part in [(DISPLAY, "AwsName$u20$as$u20$core..fmt..Display"),
                              (PARSE, "AwsName$u20$as$u20$core..str..traits..FromStr"),
                              ("data", "name_probe5NAMES17h")]:
                if part in sym[0]:
                    require(key not in found and not sym[3], "ambiguous symbol")
                    found[key] = obj, sym

    obj, sym = found["data"]
    storage = obj.section(sym[2])
    names = []
    for off, kind, add, ref in obj.rels(sym[2]):
        require((off, kind) == (16*len(names), 1), "absolute field")
        length, = struct.unpack_from("<Q", storage, off+8)
        start = ref[3]+add
        require(0 <= start <= len(obj.section(ref[2]))-length, "compiler string range")
        names.append(obj.section(ref[2])[start:start+length])
    arrays = [table_entries(b, storage, names, read, links) for b in TABLES]
    # The second array is referenced from the local visitor. The other
    # copy is consumed outside the CGU and gives a distinct control.
    destinations = dict(zip(names, arrays[1], strict=True))
    require(sum(a == b for a, b in zip(*arrays)) == 15, "literal sharing")
    external = ITEMS / "RE-002-node115-thinlto-external-slots-link/bindings.json"
    pad, = [a for k, s, a in json.loads(external.read_bytes())["bindings"] if (k, s) == (9, PAD)]
    require(links[pad] == 0x167FA70, "Formatter::pad")
    # Two contiguous compiler tables precede the visitor's first string.
    parse_table = arrays[1][0]-12*4
    records, source = [], bytearray()
    for start, count in [(DISPLAY, 79), (PARSE, 12)]:
        obj, sym = found[start]
        raw = obj.section(sym[2])
        frame = frames[start]
        require(sym[4] == len(raw) == frame["end"]-start, "full FDE")
        first, *rest = obj.rels(sym[2])
        off, kind, add, ref = first
        require(kind == 2 and obj.section(ref[2]) == bytes(4*count), "jump storage")
        offsets = []
        for pos, k, shift, func in obj.rels(ref[2]):
            require((pos, k, func[2]) == (len(offsets)*4, 2, sym[2]), "jump relocation")
            offsets.append(shift-pos)
        require(len(offsets) == count, "jump count")
        jt = parse_table-count*4 if start == DISPLAY else parse_table
        table = jump_table(start-jt, offsets, len(raw))
        require(read(jt, len(table)) == table, "adjacent jump table")
        fields = [[off, kind, add, jt]]
        require(len(rest) == (158 if start == DISPLAY else 0), "display arms")
        for i in range(0, len(rest), 2):
            o, k, a, string = rest[i]
            p, op, adjust, call = rest[i+1]
            name = obj.section(string[2])
            if string[1] == 1:
                name = name[string[3]:string[3]+string[4]]
            else:
                require(string[1] == 3, "literal section")
            require((k, op, call[0]) == (2, 9, PAD), "display symbols")
            require(o-3 == offsets[names.index(name)] and p == o+14, "display arm")
            fields.extend([[o, k, a, destinations[name]], [p, op, adjust, pad]])
        linked = place(raw, start, fields)
        captured = read(start, len(raw))
        require(linked == captured, "raw code")
        record = unwind["linked_unwind"](start, prior["profile"](image, frame, obj, sym, links))
        require(record["linked_fde_sha256"] == record["target_fde_sha256"], "unwind")
        records.append(dict(start=start, size=len(raw), offset=len(source), fields=fields,
                            jumps=offsets, table=jt, unwind=record, before=digest(raw),
                            after=digest(linked), equal_before=sum(a == b for a, b in zip(raw, linked))))
        source.extend(raw)
    report = dict(sha256=digest(image), names=[s.decode() for s in names], pointers=arrays,
                  storage_sha256=digest(storage), pad=pad, records=records)
    return report, source


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as build:
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml"], check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=build, RUSTFLAGS="-Csave-temps"))
        report, source = compare(Path(build) / "release/deps")
    for filename, data in [("records.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()),
                           ("source.bin", source)]:
        path = HERE / filename
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, filename)
        print(filename, digest(data))
    for row in report["records"]:
        print(hex(row["start"]), row["equal_before"], "->", row["size"],
              "jump table", hex(row["table"]), "entries", len(row["jumps"]))


if __name__ == "__main__":
    main()
