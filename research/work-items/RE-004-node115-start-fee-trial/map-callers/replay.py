"""RE-004 #3913. Compare both start wrappers and their actual map calls."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "reverse-membership"))
import check as r

v, require = r.v, r.require
d = v.d
GET, FIND, HASH = 0x4716880, 0x3ee6c20, r.w.HASH
WIDE, SMALL = 0x5133510, 0x51336a0
SLOT = 0x64e50b8


def build(units):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp).resolve()
        base = r.w.BASE
        shutil.copy(base / "Cargo.lock", root)
        manifest = (base / "Cargo.toml").read_text(encoding="utf-8").replace("[[bin]]", "[lib]")
        manifest = manifest.replace("../../../../src", str(v.ROOT / "src"))
        (root / "Cargo.toml").write_text(manifest.replace("units = 1", f"units = {units}"), encoding="utf-8")
        source = (base / "lookup.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        source = source.replace("#![forbid(unsafe_code)]", "#![allow(dead_code, improper_ctypes)]")
        source = source.replace("derive(Eq", "derive(Clone, Copy, Eq")
        keep = ["Reverse::insert", "Alternate::get_index_of::<Account>", "other",
                "compact::start_fee_trial", "wide::start_fee_trial"]
        source = source.replace("fn main() {", "pub fn main() {" + "".join(
            f"std::hint::black_box({item} as *const ());" for item in keep))
        for file in [r.HERE / "reverse.rs", r.w.HERE / "other.rs", HERE / "callers.rs"]:
            source += file.read_text(encoding="utf-8")
        (root / "lookup.rs").write_text(source, encoding="utf-8")
        prefix = "/home/ubuntu/hl/code_Mainnet/z_vendor"
        flags = " ".join(f"--remap-path-prefix={v.ROOT}/src/node115-risk-spot-hold-{part}/vendor/{folder}={prefix}/{dest}"
                         for part, folder, dest in [("release", "indexmap-2.10.0", "indexmap"),
                                                   ("reserve", "hashbrown-0.15.2", "hashbrown-0.15.2")])
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline",
                        "--quiet", "--", "--emit=obj", "-Csave-temps"], cwd=root,
                       env=dict(os.environ, RUSTFLAGS=flags), check=True)
        print("CGUs", units, "Rust", d.digest(source.encode()))
        return [d.Object(data) for path in sorted(root.glob("target/release/deps/probe*rcgu.o"))
                if (data := path.read_bytes()).startswith(b"\x7fELF")]


def sections(objects):
    return {k[6:]: (obj, b) for obj in objects for k, b in obj.data.items()
            if k.startswith(".text.")}


def compare(objects, f):
    text = sections(objects)
    rel = f.image.relative()
    require(rel[SLOT] == 0x3c18390, "transition")
    calls = [(4, "4hash17", HASH, None), (4, "12get_index_of", r.CORE, None),
             (4, "3get17", GET, None), (9, "start_trial", SLOT, 0x3c18390)]
    plan = {WIDE: ("4wide15start_fee_trial", 391, calls),
            SMALL: ("7compact15start_fee_trial", 391, calls),
            GET: ("3get17", 205, v.PLAN[GET][2]),
            FIND: v.PLAN[FIND], r.CORE: ("12get_index_of", 290, v.PLAN[FIND][2])}
    names = {}
    rows = []
    for va, (label, size, edges) in plan.items():
        (sym,) = [k for k, (_, b) in text.items() if label in k and len(b) == size]
        obj, body = text[sym]
        require(names.setdefault(va, sym) == sym, "callee definition")
        (_, _, _, cie, code, lsda), = [x for x in v.u.object_frames(obj, {size}) if x[0] == sym]
        frame = f.get(va)
        require(frame["size"] == size, "extent")
        pad = v.u.compare(frame, f.read, cie, code, lsda)
        target = f.read(va, size)
        placed = bytearray(body)
        fields, locations = [], []
        for (i, kind, name, a), (want, pattern, dst, held) in zip(
                obj.relocations(".text." + sym), edges, strict=True):
            require(kind == want and a == -4 and body[i:i+4] == bytes(4), "operand")
            if kind == 2:
                (section,) = [k for k in obj.data if k.startswith(".data.rel.ro") and k.endswith(name)]
                off, info, add = struct.unpack("<QQq", obj.data[".rela" + section])
                path, index, value, n = obj.symbols[info >> 32]
                require((off, info & 0xffffffff, add) == (0, 1, 0), "file pointer")
                record = obj.data[section]
                require(record == f.read(dst, 24), "location")
                _, length, line, col = struct.unpack("<QQII", record)
                data = obj.data[obj.sections[index]["name"]][value:value+n]
                require(length + 1 == n and data == f.read(rel[dst], length) + b"\0", "path")
                locations.append([hex(dst), hex(rel[dst]), path, value, data.decode(), line, col])
            elif kind == 4:
                key = name.removeprefix(".text.")
                require(pattern in key and key in text and names.setdefault(dst, key) == key,
                        "direct symbol")
                require(body[i-1] == 0xe8, "call")
            else:
                require(pattern in name and rel[dst] == held, "GOT")
            struct.pack_into("<i", placed, i, dst - va - i + a)
            fields.append(dict(offset=i, width=4, kind=kind, symbol=name, addend=a, va=hex(dst)))
        require(placed == target, f"placement {va:x}")
        for i in range(size):
            placed[i] ^= 1
            require(placed != target, "mutation")
            placed[i] ^= 1
        rows.append(dict(va=hex(va), symbol=sym, source=body.hex(), target=target.hex(),
                         fields=fields, comparison=d.compare(body, target, fields),
                         locations=locations, cie=cie.hex(), cfi=code.hex(), padding=pad,
                         flips=size))
    require(rows[3]["locations"] == rows[4]["locations"], "shared diagnostics")
    return rows, text[names[HASH]][1].hex()


if __name__ == "__main__":
    f = v.u.Frames(d.read_target(d.NODE.read_bytes()))
    print("RE-004 #3913", d.SHA)
    result = compare(build(16), f)
    require(result == compare(build(16), f), "repeat")
    rows, h = result
    require(len(bytes.fromhex(h)) == 355 and f.get(HASH)["size"] == 363, "hash gap")
    require(rows[0]["source"] != rows[1]["source"], "layout control")
    for row in rows:
        print(row["va"], row["comparison"]["raw_equal_bytes"], row["flips"], row["padding"])
    print("GOT", hex(SLOT), hex(f.image.relative()[SLOT]), "hash gap 355/363")
    print(json.dumps(result, sort_keys=True))
