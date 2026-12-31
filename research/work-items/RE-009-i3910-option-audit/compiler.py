"""Read fresh x86-64 objects, without opening any node artifact or registry."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path("tools").resolve()))
from unwind_compare_115 import Object


def check(ok, what):
    if not ok:
        raise ValueError(what)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def abi(path):
    keys = """
        options db family descriptor descriptor_options wal stats per_level
        write_buffer mode bottom table none snappy inherit checkpoint implementation
        style level universal immutable_style mutable_mode mutable_bottom
        mutable_per_level universal_percent
    """.split()
    obj = Object(path.read_bytes())
    [(k, v, n)] = [(k, v, n) for sym, t, k, v, n in obj.syms if t == 1 and obj.text(sym) == "layout"]
    check(n == len(keys) * 8 and not obj.relocations(k), "layout")
    return dict(zip(keys, struct.unpack_from(f"<{len(keys)}Q", obj.section(k), v), strict=True))


def function(obj, k, i, n, rust):
    raw = obj.section(k)[i:i+n]
    relas, seen, literals = [], set(), set()
    for at, (kind, sym, add) in sorted(obj.relocations(k).items()):
        if not i <= at < i + n:
            continue
        off = at - i
        span = set(range(off, off + 4))
        check(kind in ((2, 9) if rust else (2, 4, 42)) and not seen.intersection(span)
              and raw[off:off+4] == bytes(4), "overlap, nonzero data or wrong RELA")
        seen |= span
        name = obj.symbol(sym)
        if rust and kind == 2:
            _, t, sec, start, size = obj.syms[sym]
            check(t == 1 and obj.section_name(sec).startswith(".rodata") and
                  not obj.relocations(sec) and start + size <= len(obj.section(sec)), "literal")
            data = obj.section(sec)[start:start+size]
            literals.add(data)
            name = "literal:" + digest(data)
        relas.append(dict(offset=off, kind=kind, addend=add, symbol=name))
    result = dict(size=n, sha256=digest(raw), code=raw.hex(), fields=relas)
    if rust:
        [literal] = literals
        frame = obj.frame(k, i)
        check(frame["range"] == n and frame["personality"] is frame["lsda"] is None, "zR")
        fs, start, end, _, _ = obj._sites[k, i]
        fde = obj.section(fs)[start:end]
        check(fde[8:12] == bytes(4) and fde[16:] == frame["cfa"], "FDE field or program")
        rel = obj.relocations(fs)[start+8]
        check(obj.place(rel) == (k, i), "FDE initial location")
        result.update(literal=literal.hex(), cie=frame["cie"].hex(), fde=fde.hex())
    return result



def fold(directory):
    # Use the 5,661-byte specialization's PLT32 symbol, not a size-only
    # match among several same-length map folds in the inspected program.
    units = []
    for dep in ("node115_rocksdb_checkpoint", "rocksdb"):
        units.extend(Object(p.read_bytes()) for p in sorted(
            (directory / "target/release/deps").glob(f"marker_reference-*.{dep}-*.rcgu.o")))
    [entry] = [(o, k, i, n) for o in units for names, k, i, n in o.functions()
               if n == 5661 and any("7open_cf17h" in name for name in names)]
    caller, k, i, n = entry
    bindings = caller.relocations(k)
    kind, sym, add = bindings[i+168]
    wanted = caller.symbol(sym)
    check(kind == 4 and add == -4 and "4fold17h" in wanted, "fold binding")
    family = json.loads(Path("research/work-items/RE-009-i3910-family-link/compiler.json").read_bytes())
    base = family["sections"]
    check([168, 4, -4, base["fold"]["symbol"]] in base["open"]["fields"],
          "unrelated original specialization")
    check([(at-i, kind, add) for at, (kind, _, add) in bindings.items()] ==
          [(at, kind, add) for at, kind, add, _ in base["open"]["fields"]], "caller field layout")
    actual, ref = caller.body(k, i, n)[0], bytes.fromhex(base["open"]["raw"])
    differences = [[j, x, y] for j, (x, y) in enumerate(zip(actual, ref, strict=True)) if x != y]
    check(differences == [[581, 139, 141], [4914, 139, 141]], "contextual caller differences")

    def definition(symbol):
        [(obj, k, pos, n)] = [(obj, k, pos, n) for obj in units for s, _, k, pos, n in obj.syms
                              if k and obj.text(s) == symbol]
        return obj, k, pos, n

    o, k, pos, n = definition(wanted)
    raw = o.body(k, pos, n)[0]
    check(raw.hex() == base["fold"]["raw"] and n == 342, "fold bytes")
    fields, extra = [], {}
    for (at, (kind, sym, add)), (off, previous, bias, prior) in zip(
            sorted(o.relocations(k).items()), base["fold"]["fields"], strict=True):
        check((at-pos, kind, add) == (off, previous, bias), "fold relocation")
        name = o.symbol(sym)
        if kind == 2:
            obj, section, start, size = definition(name)
            data = obj.section(section)[start:start+size]
            if size == 32:
                check(data.hex() == family["literals"]["panic_text"]["raw"] and
                      not obj.relocations(section), "options panic text")
                extra["panic"] = data.hex()
                name = "panic_text"
            else:
                check(size == 24 and data[:8] == bytes(8), "Location size")
                length, line, column = struct.unpack_from("<QII", data, 8)
                [(where, (rel, file, offset))] = obj.relocations(section).items()
                check((where, rel, offset) == (start, 1, 0), "file pointer")
                _, _, sd, addr, _ = obj.syms[file]
                if sd == 0:
                    obj, sd, addr, _ = definition(obj.symbol(file))
                path = obj.section(sd)[addr:addr+length].decode()
                original = family["literals"]["location"]
                check(path.endswith(original["file_suffix"]) and line == original["line"] and
                      column == original["column"], "same embedded file and coordinates")
                # Build roots vary across hosts. Keep the suffix and coordinates only.
                extra["location"] = dict(file=original["file_suffix"], line=line, column=column)
                name = "location"
            check(prior == family["literals"][name]["symbol"], "fold literal edge")
        elif kind == 4 and name != "_Unwind_Resume":
            check("OptionsMustOutliveDB" in name and prior == base["options"]["symbol"], "drop")
            obj, section, start, size = definition(name)
            body = obj.body(section, start, size)[0]
            check(body.hex() == base["options"]["raw"], "drop body")
            extra["drop_sha256"] = digest(body)
            extra["drop_offsets"] = list(obj.relocations(section))
            name = "OptionsMustOutliveDB"
        else:
            check(name == prior, "different external symbol")
        fields.append(dict(offset=off, kind=kind, addend=add, symbol=name))
    frame = o.frame(k, pos)
    check(frame["range"] == n and frame["personality"] == "rust_eh_personality" and
          not frame["types"], "personality")
    fs, start, end, _, _ = o._sites[k, pos]
    fde = bytearray(o.section(fs)[start:end])
    check(o.place(o.relocations(fs)[start+8]) == (k, pos) and fde[16:] == frame["cfa"], "fold FDE")
    lsda, _ = o.place(o.relocations(fs)[start+17])
    fde[4:8] = bytes(4)
    return dict(lsda_alignment=o.sh[lsda][8], size=n, code=raw.hex(), sha256=digest(raw), fields=fields, **extra,
                cie=frame["cie"].hex(), fde=fde.hex(), lsda=frame["lsda"].hex(),
                personality=frame["personality"], caller_sha256=digest(actual),
                caller_reference_sha256=digest(ref), caller_differences=differences,
                caller_edge_offset=168, caller_relas=len(bindings))


def extract(directory):
    result = dict(layout=abi(directory / "layout.o"))
    name = "_ZN7rocksdb19ColumnFamilyOptionsC2Ev"
    for label in ("options", "no-snappy"):
        obj = Object((directory / f"{label}.o").read_bytes())
        [(k, i, n)] = [(k, i, n) for names, k, i, n in obj.functions() if name in names]
        result[label] = function(obj, k, i, n, False)
    pattern = re.compile(r"_ZN7rocksdb10checkpoint10Checkpoint3new17h[0-9a-f]{16}E")
    outputs = {}
    for crate in ("checkpoint_probe", "node115_rocksdb_checkpoint"):
        found = []
        for path in sorted((directory / "target/release/deps").glob(f"marker_reference-*.{crate}-*.rcgu.o")):
            obj = Object(path.read_bytes())
            for names, k, i, n in obj.functions():
                if any(pattern.fullmatch(symbol) for symbol in names):
                    found.append(function(obj, k, i, n, True))
        [record] = found
        outputs[crate] = record
    a, b = outputs.values()
    # A CIE back pointer is relative to its containing relocatable object.
    def normalized(row):
        raw = bytes.fromhex(row["fde"])
        return dict(row, fde=(raw[:4] + bytes(4) + raw[8:]).hex())
    check(normalized(a) == normalized(b), "probe and maintained checkpoint functions disagree")
    result["checkpoint"] = normalized(a)
    result["origins"] = list(outputs)
    result["fold"] = fold(directory)
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    args = cli.parse_args()
    print(json.dumps(extract(args.directory), indent=2, sort_keys=True))
