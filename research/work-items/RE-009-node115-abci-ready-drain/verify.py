"""RE-009 #3923. Live ABCI drains, timer scans and cleanup. Static only."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("returned", HERE.parent / "RE-009-node115-abci-round-return/verify.py")
ret = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ret)
p, d, require = ret.p, ret.d, ret.require
FLAGS = ["--edition=2024", "-Awarnings", "-O", "--emit=obj", "-Clto=thin",
         "-Ccodegen-units=8", "-Coverflow-checks=yes"]
PATHS = [(0x275fe30, 0x2dcdfa0, 0x2778520, 0x24c1690, 0x24a8510, 0x239c8a0, 0x28ae260),
         (0x2760030, 0x2dce720, 0x2779b90, 0x24c3a60, 0x24a7ef0, 0x239b320, 0x28ae690)]
ROW, COLLECT, NEXT, RESERVE = 0x22fc4b0, 0x2368160, 0x2447f90, 0x231e050
release = ("drop_in_place$LT$probe..Row$GT$", 4, ROW)
step = ("10dying_next", 4, NEXT)
collect = ("9from_iter", 4, COLLECT)
error = ("12handle_error", 9, 0x64df498)
unwrap = ("13unwrap_failed", 9, 0x64df830)
p.stream.SLOTS.update({0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df830: 0x1680c10,
                       0x64df730: 0x1680e60})
p.EXTENTS.update({ROW: 248, COLLECT: 641, NEXT: 938, RESERVE: 142})
p.FIELDS[COLLECT] = [error, ("malloc", 9, 0x64df480), step, step, ("do_reserve", 4, RESERVE),
                     step, p.CLEAN, step, p.CLEAN, ret.FREE, p.RESUME, step, p.RESUME, p.CLEAN]
p.FIELDS[NEXT] = [ret.FREE]*4 + [(".data.rel.ro.", 2, 0x642fba8), unwrap, (".data.rel.ro.", 2, 0x642fc20), unwrap]
p.FIELDS[RESERVE] = [error, ("finish_grow", 4, 0x231dc90), error]
for drain, scan, vec, ring, pred, tree, quorum in PATHS:
    p.EXTENTS.update({drain: 503, scan: 967, vec: 172, ring: 484, pred: 1562, tree: 2059})
    p.FIELDS[drain] = [("6retain17", 4, scan), release, release, ("memmove", 9, 0x64df568),
                       ("Vec$LT$probe..Row", 4, vec), p.RESUME, p.CLEAN]
    p.FIELDS[scan] = [("10retain_mut", 4, ring), collect, step, ("ExtractIf", 4, tree),
                      collect, step, p.RESUME]
    p.FIELDS[vec] = [release, ret.FREE, release, ret.FREE, p.RESUME, p.CLEAN]
    p.FIELDS[ring] = [("4ring17", 4, pred)]*2 + [
        ("anon.", 2, 0x457ee0), ("anon.", 2, 0x64315c0), ("5panic", 9, 0x64df730)]


def data(obj, name):
    (_, index, start, size), = [sym for sym in obj.symbols if sym[0] == name]
    section = obj.sections[index]["name"]
    return section, obj.data[section][start:start+size] if size else obj.data[section][start:]


def constants(obj, rec):
    values = {}
    for ref in rec["relocations"]:
        if ref["kind"] != 2:
            continue
        name = ref["symbol"]
        section, raw = data(obj, name)
        if len(raw) == 32:
            values[name] = raw.decode()
        else:
            at, info, add = struct.unpack("<QQq", obj.data[".rela"+section])
            kind = info & 0xffffffff
            _, idx, base, _ = obj.symbols[info >> 32]
            require((at, kind, raw[:8]) == (0, 1, bytes(8)), "path relocation")
            length, line, column = struct.unpack("<QII", raw[8:])
            text = obj.data[obj.sections[idx]["name"]][base+add:base+add+length]
            require(length <= len(text), "location length")
            values[name] = [text[:length].decode(), line, column]
    return values


def build(src, control=False, secondary=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp)/"probe.rs").write_text(src, encoding="utf-8")
        flags = FLAGS + (["-Ccodegen-units=3"] if secondary else [])
        subprocess.run(["rustc", "+1.95.0", *flags, "probe.rs"], cwd=tmp, check=True)
        units = [d.Object(f.read_bytes()) for f in sorted(Path(tmp).glob("probe.probe.*.o"))]
    funcs = {fn[0]: (o, *fn) for o in units for fn in o.functions}
    records = {"drain": p.extract(*funcs["drain"])}
    if control == "drain":
        return records["drain"]
    if secondary:
        row, = [n for n in funcs if release[0] in n and ".llvm." not in n]
        collector, = [n for n in funcs if "9from_iter" in n and "SpecFromIter" in n]
        records["collect"] = p.extract(*funcs[collector])
        name = records["collect"]["relocations"][2]["symbol"].removeprefix(".text.")
        rec = p.extract(*funcs[name])
        rec["data"] = constants(funcs[name][0], rec)
        records["step"] = rec
        records["row"] = p.extract(*funcs[row])
        return records
    # Follow actual symbols, including promoted local copies.
    for key, parent, field in [("scan", "drain", 0), ("vec", "drain", 4), ("ring", "scan", 0),
                               ("collect", "scan", 1), ("step", "scan", 2), ("reserve", "collect", 4),
                               ("row", "drain", 1)]:
        name = records[parent]["relocations"][field]["symbol"].removeprefix(".text.")
        obj, _, idx, off, size = funcs[name]
        if key in ("ring", "reserve"):
            sec = obj.sections[idx]["name"]
            require(sec in (".text."+name, ".text.unlikely."+name) and off == 0 and size == len(obj.data[sec]), key)
            refs = [dict(offset=a, width=4, kind=k, symbol=s, addend=b)
                    for a,k,s,b in obj.relocations(sec)]
            pc, = [a for a,k,s,b in obj.relocations(".eh_frame") if (k,s,b) == (2,sec,0)]
            frame = obj.data[".eh_frame"]
            length, = struct.unpack_from("<I", frame, pc-8)
            record = dict(symbol=name, body=obj.data[sec].hex(), relocations=refs,
                          object_fde=frame[pc-8:pc-4+length].hex())
        else:
            record = p.extract(*funcs[name])
        record["data"] = constants(obj, record)
        records[key] = record
        if control == key:
            return record
    return records


def check_data(node, va, rec):
    for ref, (_, _, dest) in zip(rec["relocations"], p.FIELDS[va], strict=True):
        if ref["kind"] != 2:
            continue
        value = rec["data"][ref["symbol"]]
        pos = node.offset(dest)
        if isinstance(value, str):
            require(value.encode() == node.blob[pos:pos+32], "assertion string")
        else:
            n, line, col = struct.unpack_from("<QII", node.blob, pos+8)
            start = node.offset(node.relative()[dest])
            require(value == [node.blob[start:start+n].decode(), line, col], "source location")


def verify(node, records):
    require(p.stream.imported(node, 0x64df568) == b"memmove", "memmove")
    plt = ret.writer.bindings(node)["plt_slot"]
    results = []
    for drain, scan, vec, ring, *_ in PATHS:
        group = {drain: "drain", scan: "scan", vec: "vec", ring: "ring", ROW: "row",
                 COLLECT: "collect", NEXT: "step", RESERVE: "reserve"}
        for va, key in group.items():
            rec = records[key]
            if key == "row":
                continue
            for ref, (_, _, dest) in zip(rec["relocations"], p.FIELDS[va], strict=True):
                if dest in group:
                    require(ref["symbol"].removeprefix(".text.") == records[group[dest]]["symbol"], "edge")
            if va in (COLLECT, NEXT, RESERVE) and drain != PATHS[0][0]:
                continue
            check_data(node, va, rec)
            if va == NEXT:
                rec["comparison"] = d.compare(bytes.fromhex(rec["body"]), p.native(node, va), rec["relocations"])
                require(not rec["comparison"]["relocation_qualified"], "step mismatch changed")
                print(hex(va), rec["comparison"]["equal_non_relocation_bytes"], "/906 single-profile")
                continue
            if key in ("ring", "reserve"):
                p.stream.START, p.stream.END, p.stream.FIELDS = va, va+p.EXTENTS[va], p.FIELDS[va]
                metric = p.stream.compare(bytes.fromhex(rec["body"]), rec, p.native(node, va))
                address = p.stream.native_frame(node)
                pos = node.offset(address)
                size, = struct.unpack_from("<I", node.blob, pos)
                frame = node.blob[pos:pos+4+size]
                obj = bytes.fromhex(rec["object_fde"])
                require(struct.unpack_from("<iIB", frame, 8) == (va-address-8, p.EXTENTS[va], 0)
                        and obj[12:].rstrip(b"\0") == frame[12:].rstrip(b"\0"), "CFI")
                print(hex(va), metric["raw_equal_bytes"], "raw,", metric["non_relocation_bytes"],
                      "outside RELA, FDE", hex(address))
                results.append(dict(start=va, comparison=metric, destinations=[f[2] for f in p.FIELDS[va]],
                                    frame=frame.hex(), frame_address=hex(address), **rec))
            else:
                results.append(p.verify_body(node, va, rec, 8))
    return results, plt


def anchors(node):
    out = {}
    def span(start, a, b):
        ins = d.decode(p.native(node, start), start)
        while a < b:
            i = ins[a]
            out[hex(a)] = [i.bytes.hex(), i.mnemonic+" "+i.op_str]
            a += i.size
        require(a == b, "instruction range")
    span(0x2c71eb0, 0x2c7435e, 0x2c743d9)
    span(0x2c71eb0, 0x2c7447e, 0x2c744c7)
    for pc, (drain, scan, vec, ring, pred, tree, quorum) in zip([0x2c7439e, 0x2c743d4], PATHS):
        require(out[hex(pc)][1] == f"call {drain:#x}", "caller")
        for va, off in [(pred, 0x1c8), (tree, 0x4cb)]:
            span(va, va+off, va+off+5)
            require(out[hex(va+off)][1] == f"call {quorum:#x}", "quorum path")
        node.exact_fde(quorum)
        span(pred, pred+0x41b, pred+0x441)
        require(out[hex(pred+0x42d)][1] == "cmp rdx, qword ptr [rsi]", "budget")
    return out


def main(args):
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 Linux node #115", d.SHA)
    print("rustc +1.95.0", *FLAGS, "probe.rs")
    files = [HERE/"probe.rs", ret.PROBE/"alloc.rs", Path("src/node115-base/src/l1_map.rs").resolve()]
    src = files[0].read_text(encoding="utf-8").replace("../../../src", str(Path("src").resolve()))
    src = src.replace('include!("../RE-009-node115-abci-round-outcome-map/probe/alloc.rs");', files[1].read_text(encoding="utf-8"))
    records = build(src)
    require(records == build(src), "repeat build")
    rows, plt = verify(node, records)
    print("Secondary build with -Ccodegen-units=3")
    extra = build(src, secondary=True)
    require(extra == build(src, secondary=True), "repeat secondary build")
    for key in ["collect", "step", "row"]:
        require(extra[key]["symbol"].split(".llvm.")[0] == records[key]["symbol"].split(".llvm.")[0],
                "specialization")
    p.FIELDS[ROW] = [ret.FREE, ("Drop$GT$4drop", 4, 0x2478910), ret.FREE,
                     ("10dying_next", 4, 0x2448aa0), ("L1Map", 4, 0x22fdf30), p.RESUME, p.CLEAN]
    for va, key in [(ROW, "row"), (NEXT, "step"), (COLLECT, "collect")]:
        check_data(node, va, extra[key])
        rows.append(p.verify_body(node, va, extra[key], 3))
    print("Secondary drain", len(extra["drain"]["body"])//2, "B")
    rows[0]["source_offset"] = 0
    census = ret.writer.census(node, rows[0])
    require(set(census["hits"]) == {hex(path[0]) for path in PATHS}, "drain family")
    controls = {}
    for key, va, before, after in [
        ("drain", 0x275fe30, "1000", "999"),
        ("drain", 0x275fe30, "!r.1.is_empty()", "!r.2.is_empty()"),
        ("scan", 0x2dcdfa0, "m.len() < 32", "m.len() <= 32"),
    ]:
        require(src.count(before) == 1, "control")
        rec = build(src.replace(before, after), key)
        code = bytes.fromhex(rec["body"])
        if len(code) == p.EXTENTS[va]:
            rec["comparison"] = d.compare(code, p.native(node, va), rec["relocations"])
            require(not rec["comparison"]["relocation_qualified"], "control qualified")
        print(after, len(code), "B rejected", rec.get("comparison", {}).get("non_relocation_difference_offsets", []))
        controls[after] = rec
    # The two native copies have the same mask. Swapping their placed calls must fail.
    first, second = PATHS[0][0], PATHS[1][0]
    p.stream.START, p.stream.END, p.stream.FIELDS = first, first+503, p.FIELDS[first]
    for index in [0, 4]:
        code = bytearray(p.native(node, first))
        at = rows[0]["relocations"][index]["offset"]
        struct.pack_into("<i", code, at, p.FIELDS[second][index][2]-first-at-4)
        try:
            p.stream.compare(bytes.fromhex(rows[0]["body"]), rows[0], bytes(code))
        except ValueError as exc:
            require(str(exc) == "placed text", str(exc))
        else:
            raise ValueError("crossed drain edges")
    print("Crossed scan and vector edges rejected")
    row = records["row"]
    print("Row", len(row["body"])//2, "vs", len(p.native(node, ROW)))
    sites = anchors(node)
    print(len(sites), "caller and callback anchors. Repeat builds agree.")
    result = dict(target_sha256=d.SHA, records=rows, census=census, controls=controls, row=row,
                  anchors=sites, step_miss=records["step"], secondary_drain=extra["drain"], resume_slot=plt, memmove_slot="0x64df568",
                  sources={str(f.relative_to(Path.cwd())): d.digest(f.read_bytes()) for f in files})
    for path, raw in [("compiled.json", (json.dumps(result, indent=2)+"\n").encode()),
                      ("body.bin", bytes.fromhex(rows[0]["body"]))]:
        if args.write:
            (HERE/path).write_bytes(raw)
        require((HERE/path).read_bytes() == raw, path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args())
