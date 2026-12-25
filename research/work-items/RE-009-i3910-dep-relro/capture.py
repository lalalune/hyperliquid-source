"""Export unlinked records from the two rustc probes and earlier ET_REL captures."""
import hashlib
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
WORK = "research/work-items/"
PRIOR = {
    "restore": "RE-009-i3910-restore-drops/objects.json",
    "support": "RE-009-i3910-restore-drops/support.json",
    "contract": "RE-009-i3910-account-link/compiler.json",
    "base": "RE-009-i3910-db-ffi/compiler.json",
    "rayon": "RE-009-i3910-rayon-link/compiler.json",
    "twins": "RE-009-i3910-drop-twins/compiler.json",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(data):
    return (json.dumps(data, indent=1, sort_keys=True) + "\n").encode()


def sources(root):
    files = [WORK + x for x in PRIOR.values()]
    files.append(WORK + "RE-009-node115-abci-round-outcome-map/probe/alloc.rs")
    for module in ("node115-base/vendor/anyhow-1.0.86", "node115-db/vendor/base64-0.20.0",
                   "node115-db/vendor/shlex-1.3.0"):
        directory = root / "src" / module
        files.append(str((directory/"Cargo.toml").relative_to(root)))
        files.extend(str(x.relative_to(root)) for x in sorted((directory/"src").rglob("*.rs")))
    return {**{x: digest((root/x).read_bytes()) for x in files},
            **{x: digest((HERE/x).read_bytes()) for x in ("build.sh", "probe.rs", "anyhow.rs")}}


def machine(row):
    def convert(f):
        if isinstance(f, dict):
            return [f["offset"], f["kind"], f["addend"]]
        return [f, None, None] if isinstance(f, int) else f[:3]
    return dict(raw=row["raw"], fields=[convert(f) for f in row["fields"]], symbol=row["symbol"])


def capture(root, directory):
    from byte_progress import require
    from unwind_compare_115 import Object
    records, code, language = {}, {}, {}
    prior = {k: json.loads((root/WORK/f).read_bytes()) for k, f in PRIOR.items()}
    types = {}
    roles = ("drop", "ref", "box", "cast", "front", "none")
    for probe in ("driver", "errors"):
        funcs, duplicates = {}, set()
        for path in sorted(directory.glob(probe+".*.rcgu.o")):
            if path.name.split(".")[1] not in (probe, "base64", "shlex", "anyhow"):
                continue
            obj = Object(path.read_bytes())
            for names, section, start, size in obj.functions():
                for name in names:
                    require(start == 0 and len(obj.section(section)) == size, "compiler section")
                    if name in funcs:
                        duplicates.add(name)
                    funcs[name] = obj, section

        def func(symbol):
            require(symbol not in duplicates, "duplicate function "+symbol)
            obj, sec = funcs[symbol]
            fields = [[k, t, add] for k, (t, _, add) in sorted(obj.relocations(sec).items())]
            return dict(raw=obj.section(sec).hex(), fields=fields, symbol=symbol)

        def section(symbol, off):
            obj, sec = funcs[symbol]
            kind, idx, add = obj.relocations(sec)[off]
            _, _, dest, pos, _ = obj.syms[idx]
            require((kind, add, pos) == (2, -4, 0) and dest > 0, "local RIP reference")
            return obj, dest

        def child(symbol, off):
            obj, dest = section(symbol, off)
            data = obj.section(dest)
            fields = {}
            for k, (kind, idx, add) in sorted(obj.relocations(dest).items()):
                require(kind == 1 and k % 8 == 0 and data[k:k+8] == bytes(8), "absolute slot")
                fields[str(k)] = [obj.symbol(idx), add]
            return dict(raw=data.hex(), fields=fields)

        if probe == "driver":
            for token, label in (("5bytes6Quoter5quote", "shlex"), ("6base646encode6encode", "base")):
                entry, = [x for x in funcs if token in x]
                code[label+"_probe"] = func(entry)
                for off, typ, _ in func(entry)["fields"]:
                    if typ != 2:
                        continue
                    row = child(entry, off)
                    raw = bytes.fromhex(row["raw"])
                    if len(raw) == 24:
                        obj, sec = section(entry, off)
                        (kk, (kind, i, add)), = obj.relocations(sec).items()
                        _, _, s, pos, _ = obj.syms[i]
                        _, length, line, col = struct.unpack("<QQII", raw)
                        path = obj.section(s)[pos+add:pos+add+length]
                        require(kk == 0 and kind == 1 and len(path) == length, "source path")
                        key = label+"_"+str(line)
                        require(key not in records, "repeated location")
                        records[key] = dict(**row, path=path.decode(), from_probe=off)
                    if len(raw) == 32:
                        require(label == "base" and sorted(row["fields"]) == ["0", "24"], "UTF-8 vtable")
                        records["utf8"] = dict(**row, from_probe=off)
                        for k, (sym, add) in row["fields"].items():
                            require(add == 0 and "FromUtf8Error" in sym, "FromUtf8Error")
                            code["utf8_"+k] = func(sym)
            continue

        for name in funcs:
            if "anyhow..Error$GT$9construct" not in name:
                continue
            row = child(name, 8)
            syms = [row["fields"][str(i*8)][0] for i in range(6)]
            require(row["raw"] == "00"*48 and len(row["fields"]) == 6 and
                    not any(x[1] for x in row["fields"].values()), "anyhow table")
            borrowed = child(syms[1], 7)
            boxed = child(syms[2], 6)
            display = borrowed["fields"]["32"][0]
            group, = [label for label, token in (("quote", "shlex..QuoteError"),
                       ("message", "MessageError"), ("integer", "TryFromIntError"),
                       ("format", "core3fmtNtB5_5Error")) if token in display]
            require(group not in types, "duplicate error class")
            code[group+"_constructor"] = func(name)
            records[group] = row
            for key, symbol in zip(roles, syms):
                code[group+"_"+key] = func(symbol)
            obj, sec = funcs[syms[3]]
            _, idx, _ = obj.relocations(sec)[8]
            _, _, dst, pos, _ = obj.syms[idx]
            types[group] = dict(display=display, id=obj.section(dst)[pos:pos+16].hex())
            if group == "quote":
                for side, symbol, data, off in (("borrow", syms[1], borrowed, 7), ("boxed", syms[2], boxed, 6)):
                    records[side] = data
                    obj, index = section(symbol, off)
                    for k, (s, add) in data["fields"].items():
                        require(add == 0, "trait slot")
                        if k != "40":
                            code[side+"_"+k] = func(s)
                        else:
                            _, idx, _ = obj.relocations(index)[40]
                            _, _, dest, pos, _ = obj.syms[idx]
                            require(not pos, "supertrait position")
                            language[side] = dict(raw=obj.section(dest).hex(),
                                                  fields=sorted(obj.relocations(dest)))
    require(set(types) == {"quote", "message", "integer", "format"}, "four constructor types")

    restore = prior["restore"]
    for key, addr in (("duration", 0x15eae30), ("borrow", 0x14cb630), ("boxed", 0x14cb970),
                      ("quote", 0x14cbe80), ("message", 0x4303220), ("shlex", 0x5c67050)):
        r = restore[hex(addr)]
        parent = r["sections"][r["root"]]
        code["source_"+key] = machine(parent)
        for ref in parent["fields"]:
            if ref["kind"] != 2 or not ref.get("child"):
                continue
            spec = r["sections"][ref["child"]]
            if key == "duration":
                require(ref["offset"] == 71, "Duration")
                records[key] = dict(raw=spec["raw"], fields={str(x["offset"]): [x["symbol"], x["addend"]]
                                                             for x in spec["fields"]})
            elif key == "shlex":
                data = bytes.fromhex(spec["raw"])
                if len(data) == 24:
                    line = struct.unpack("<QQII", data)[2]
                    require(records["shlex_"+str(line)]["raw"][32:] == data[16:].hex(), "vendor coordinate")
            else:
                require(records[key]["raw"] == spec["raw"] and
                        sorted(int(x) for x in records[key]["fields"]) == sorted(f["offset"] for f in spec["fields"]),
                        "restore cross-check")
    code["duration_method"] = machine(prior["support"]["duration"])
    for group in ("integer", "format"):
        q = prior["twins"]
        require(q["tables"][group]["type_id"] == types[group]["id"], "error type")
        code["source_"+group] = machine(q["bodies"][group])
    code["source_base"] = machine(prior["base"]["functions"][15])
    require(prior["base"]["literals"]["vtable"] == records["utf8"]["raw"], "base vtable")
    for suffix, line, col in prior["base"]["locations"].values():
        rec = records["base_"+str(line)]
        require(rec["path"].endswith(suffix) and bytes.fromhex(rec["raw"])[16:] == struct.pack("<II", line, col),
                "base coordinates")
    contract = prior["contract"]["contract"]
    code["source_decoder"] = machine(contract)
    value, = [obj for name, obj in contract["values"].items() if name.startswith(".data.rel.ro")]
    require(value["raw"] == "00"*24 and len(value["texts"]) == 3, "contract array")
    records["contract"] = dict(raw=value["raw"], fields={str(i*8): [text, 0]
                                                          for i, text in enumerate(value["texts"])})
    for key, group in prior["rayon"]["rows"].items():
        bridge = group["bridge"]
        code["source_"+key] = machine(bridge)
        f, = [x for x in bridge["fields"] if x["offset"] == 734]
        spec = f["data"]
        row = dict(raw=spec["raw"], fields={"0": ["path", 0]}, path=spec["path"])
        require(spec["pointer_kind"] == 1 and row == records.setdefault("slice", row), "Rayon slice")
    require(len(records) == 16, "scope")
    return dict(inputs=sources(root), code=code, records=records, types=types, supertraits=language)
