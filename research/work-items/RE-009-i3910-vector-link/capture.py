"""Capture complete functions from the two independently linked Linux probes."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from unwind_compare_115 import Image

CASES = {"snapshot-vectors": "a-snapshot-vectors", "snapshot-root": "a-root-release"}


def packet(name):
    return ROOT / "research/work-items" / ("RE-009-i3910-" + CASES[name])


def contents(im, sec):
    s = im.secs[sec]
    return im.data[s["offset"]:s["offset"]+s["size"]]


def source_name(symbol):
    if "bufwriter..BufWriter$LT$W$GT$" in symbol:
        return "writer"
    if "drop_in_place" not in symbol:
        return None
    if "snapshot_vectors..snapshot.." in symbol:
        if "..Record$GT$" in symbol:
            return "record"
        return "vec200" if "3_usize" in symbol else "vec208"
    if "snapshot_root..snapshot_root..SnapshotRoot" in symbol:
        return "child" if "option..Option" in symbol else "root"
    return None


def resolve(im, site, key):
    if key == "_Unwind_Resume":
        offset = im._offset(".plt", site)
        require(im.data[offset:offset+2] == b"\xff\x25", "resume jump")
        slot = site+6+struct.unpack_from("<i", im.data, offset+2)[0]
        names = [sym[0] for sym in im._symtab(".dynsym", ".dynstr")]
        got, = [names[info >> 32] for place, info, add in
                struct.iter_unpack("<QQq", contents(im, ".rela.plt"))
                if place == slot and info & 0xffffffff == 7 and add == 0]
        require(got == key, "source jump slot")
        return got
    if key in ("_rjem_sdallocx", "panic_in_cleanup"):
        return im.slots[site]
    return site


def extract(path, name):
    im = Image(path.read_bytes(), {})
    syms = list(im._symtab(".symtab", ".strtab"))
    # Image._symtab returns names and values. Read st_size from the same ELF entries.
    table = list(struct.iter_unpack("<IBBHQQ", contents(im, ".symtab")))
    symbols = {}
    for (symbol, kind, value), (_, _, _, _, va, size) in zip(syms, table, strict=True):
        key = source_name(symbol)
        if key is None or kind != 2 or (key == "writer" and name == "snapshot-vectors"):
            continue
        require(key not in symbols and va == value, "unique STT_FUNC")
        symbols[key] = (symbol, va, size)
    expect = {"record", "vec200", "vec208"} if name == "snapshot-vectors" else {"root", "child", "writer"}
    require(symbols.keys() == expect, "Rust source functions")
    rels = list(struct.iter_unpack("<QQq", contents(im, ".rela.text")))
    rows = {}
    for key, (symbol, va, size) in symbols.items():
        if key == "writer":
            continue
        fde = im.fdes[va]
        require(fde["end"] == va+size, "source FDE")
        body = im.body(va, size)
        fields = []
        for at, info, add in rels:
            if not va <= at < va+size:
                continue
            offset, kind = at-va, info & 0xffffffff
            ref, _, value = syms[info >> 32]
            role = source_name(ref) or ("panic_in_cleanup" if ref.endswith("16panic_in_cleanup") else ref)
            require(role in ("child", "record", "writer", "_rjem_sdallocx",
                             "panic_in_cleanup", "_Unwind_Resume"), "source role")
            require(kind == (9 if role in ("panic_in_cleanup", "_rjem_sdallocx") else 4)
                    and add == -4, "source RELA")
            target = at+4+struct.unpack_from("<i", body, offset)[0]
            resolved = resolve(im, target, role)
            if kind == 9:
                require(resolved == im.names.get(value, hex(value)), "source GOT")
            else:
                require(resolved == (role if role == "_Unwind_Resume" else value), "source call")
            fields.append(dict(offset=offset, width=4, kind=kind, symbol=ref, role=role,
                               addend=add, source_address=target))
        require(len(fields) == (11 if key == "record" else 6 if key.startswith("vec") else 9),
                "source relocation count")
        row = dict(symbol=symbol, start=va, size=size, code=body.hex(), fields=fields)
        if key in ("root", "child"):
            frame = im.frame(va)
            require(frame["personality"] == "rust_eh_personality", "source personality")
            at = im._offset(".gcc_except_table", fde["lsda"])
            lsda = im.data[at:at+((len(frame["lsda"])+3) & ~3)]
            require(lsda == frame["lsda"].ljust(len(lsda), b"\0"), "source LSDA alignment")
            row["unwind"] = dict(fde=im._record_bytes(fde["fde"]).hex(),
                                 cie=im._record_bytes(fde["cie"]).hex(),
                                 fde_va=fde["fde"], cie_va=fde["cie"], lsda_va=fde["lsda"],
                                 lsda=lsda.hex(), sites=frame["sites"])
        rows[key] = row
    return rows


def compile_probes(folder):
    print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip(), flush=True)
    print(subprocess.check_output(["cargo", "+1.95.0", "-V"], text=True).strip(), flush=True)
    for name in CASES:
        path = (packet(name) / "Cargo.toml").relative_to(ROOT)
        cmd = ["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release", "-j1",
               "--manifest-path", str(path), "--", "-C", "link-arg=-Wl,--emit-relocs"]
        env = dict(os.environ, CARGO_TARGET_DIR=str(folder), CARGO_HOME=str(folder / "empty"))
        print(*cmd, flush=True)
        subprocess.run(cmd, cwd=ROOT, env=env, check=True)


def capture(folder, record):
    doc = {}
    for name in CASES:
        doc.update(extract(folder / "release" / name, name))
    check = HERE / "inputs.json"
    if record:
        check.write_text(json.dumps(doc, indent=2, sort_keys=True)+"\n")
    archived = json.loads(check.read_text())
    require(archived.keys() == doc.keys(), "function set")
    for key, row in sorted(doc.items()):
        old = archived[key]
        def fields(r):
            return [(f["offset"], f["width"], f["kind"], f["addend"], f["role"]) for f in r["fields"]]
        require(fields(old) == fields(row), "source role drift")
        metric = compare(bytes.fromhex(row["code"]), bytes.fromhex(old["code"]), row["fields"])
        require(metric["relocation_qualified"], "source instructions")
        if "unwind" in row:
            a, b = old["unwind"], row["unwind"]
            require(a["lsda"] == b["lsda"] and json.loads(json.dumps(b["sites"])) == a["sites"],
                    "source unwind sites")
            for section, offsets in [("fde", (4, 8, 17)), ("cie", (19,))]:
                left, right = [bytes.fromhex(r[section]) for r in (a, b)]
                masks = [dict(offset=o, kind=2, addend=0) for o in offsets]
                require(compare(left, right, masks)["relocation_qualified"], "source frame")
        print(key, metric["raw_equal_bytes"], "/", row["size"], "raw source agreement",
              len(row["fields"]), "fields", digest(bytes.fromhex(row["code"])))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--built", type=Path, help="use an existing private Cargo target directory")
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    if args.built:
        capture(args.built, args.record)
    else:
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
            compile_probes(Path(temp))
            capture(Path(temp), args.record)

