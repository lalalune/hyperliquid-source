"""RE-001 #3914. Compare the typed exchange vote iterators and map operations."""
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

V = runpy.run_path(str(HERE / "verify.py"))
B = runpy.run_path(str(HERE / "build.py"))
CLEAN = runpy.run_path(str(HERE / "cleanup.py"))
ROUND = runpy.run_path(str(HERE.parent / "RE-001-i3914-round-insert-115/verify.py"))
require = V["check"]
STEPS = (0x238EED0, 0x238F770)
DEFAULT = 0x2422A40
DIGEST = 0x2DC4330
TARGETS = (*STEPS, DEFAULT, DIGEST)
CHILDREN = (0x234A110, 0x244BE40, 0x24C58A0, 0x23B5550, 0x26D7CF0, 0x24C06D0)


def signature(name):
    return re.sub(r"Cs[a-zA-Z0-9]+_(?=4base|20signature_pair_probe)", "Cs_", name)


def pack(frame):
    return {k: v.hex() if isinstance(v, bytes) else json.loads(json.dumps(v, sort_keys=True))
            for k, v in frame.items() if k in uc.FIELDS or k == "sites"}


def entries(cwd, out):
    with (cwd / "src/main.rs").open("a") as main:
        main.write("\n" + (HERE / "entry.rs").read_text())
    rust = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "-Copt-level=3",
            "-Coverflow-checks=on", "-Csymbol-mangling-version=v0", "--crate-type=lib",
            "--out-dir", str(out), "-Awarnings"]
    for folder, crate in (("base", "base"), ("base-types", "base_types")):
        subprocess.run(rust + ["--crate-name", crate, "--edition=2024", folder + "/src/lib.rs"],
                       cwd=cwd, check=True)
    subprocess.run(rust + ["--crate-name=signature_pair_probe", "--edition=2021",
                           "-Ccodegen-units=1", "-Clto=off", "-Crelocation-model=pie", "--emit=obj",
                           "--extern", "base=" + str(out / "libbase.rlib"),
                           "--extern", "base_types=" + str(out / "libbase_types.rlib"), "src/main.rs"],
                   cwd=cwd, check=True)
    return [out / "signature_pair_probe.o"]


def insertion(cwd, out):
    # Reuse the identifier set's occupied-entry construction with the tracker types.
    path = cwd / "base/src/lib.rs"
    lib = path.read_text()
    model = (HERE.parent / "RE-001-node115-l1map-payload-inserts/entry.rs").read_text()
    start = model.index("            let (ring, tree) = match self")
    paired = model[start:model.index("\n        }\n        #[cfg(control)]", start)]
    begin = lib.index("    /// The attribute and the early return")
    end = lib.index("\n    }", lib.index("        let (map, idx, key) = match self", begin))
    lib = lib[:begin] + lib[lib.index("    pub fn insert_entry(", begin):
                            lib.index("        let (map, idx, key) = match self", begin)] + paired + lib[end:]
    replace = B["replace"]
    lib = replace(lib, "Entry::Occupied(entry) => Some(std::mem::replace(entry.into_mut(), value))",
                  "Entry::Occupied(mut entry) => Some(entry.insert(value))")
    lib = replace(lib, "                entry.insert(value);", "                entry.insert_entry(value).get_mut();")
    path.write_text(replace(lib, 'map.get_mut(*idx).expect("Out of bounds access")', "map[*idx]"))
    return cargo(cwd, out, "")


def iterators(cwd, out):
    return cargo(cwd, out, " -Ccodegen-units=4")


def cargo(cwd, out, flags):
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0",
               CARGO_BUILD_JOBS="2", CARGO_HOME=str(out / "home"),
               RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" + flags)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-q"],
                   cwd=cwd, check=True, env=env)
    return sorted((out / "release/deps").glob("signature_pair_probe*.o"))


def extract(paths, names, addresses):
    units = [uc.Object(path.read_bytes()) for path in paths]
    found = {}
    wanted = {signature(names[a]): a for a in addresses}
    for obj in units:
        for symbols, sec, pos, size in obj.functions():
            for symbol in symbols:
                name = B["clean"](symbol)
                addr = wanted.get(signature(name))
                if addr is None:
                    continue
                body, fields = B["extract"](obj, sec, pos, size)
                require(addr not in found, "duplicate symbol")
                data = {}
                for off, kind, _, label in fields:
                    if kind != 2:
                        continue
                    _, sym, _ = obj.relocations(sec)[pos+off]
                    _, _, idx, begin, _ = obj.syms[sym]
                    if idx and obj.section_name(idx).startswith(".rodata"):
                        data[label] = obj.section(idx)[begin:begin+20].decode()
                    else:
                        data.update(B["data_records"]((obj, sec, pos+off, 4), units))
                found[addr] = dict(name=name, body=body, fields=fields, data=data,
                                   unwind=pack(obj.frame(sec, pos)))
    if DIGEST in found:
        report_children(units, found[DIGEST])
    return [found[a] for a in addresses]


def report_children(units, row):
    image = uc.load_target()
    direct = [name for _, k, _, name in row["fields"] if k == 4 and name != "_Unwind_Resume"]
    for addr, name in zip(CHILDREN, direct, strict=True):
        definition, = [(obj, sec, pos, size) for obj in units
                       for symbols, sec, pos, size in obj.functions()
                       if name.removeprefix(".text.") in map(B["clean"], symbols)]
        raw, refs = B["extract"](*definition)
        node = image.body(addr, image.fdes[addr]["end"] - addr)
        code = bytes.fromhex(raw)
        V["fields"](code, refs)
        match = uc.same_code(code, [(off, 4) for off, *_ in refs], node)
        print("digest callee", hex(addr), "probe", len(code), "target", len(node), "fixed match", match)



def build(names):
    result = []
    for builder, addresses in ((iterators, STEPS), (entries, (DEFAULT,)), (insertion, (DIGEST,))):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            cwd = Path(tmp) / "harness"
            B["specialize"](ROOT, cwd)
            result.extend(extract(builder(cwd, Path(tmp)), names, addresses))
    return result


def primary(image):
    doc = json.loads((HERE / "records.json").read_bytes())["candidate"]
    names = {}
    for pc, form, _, _, dst, name in doc["calls"]:
        addr = int(dst, 16)
        if addr in TARGETS:
            at = V["START"] + pc
            code = image.body(at, 5)
            require(form == "direct" and code[0] == 0xe8 and
                    at + 5 + struct.unpack_from("<i", code, 1)[0] == addr, "primary target")
            require(not doc["helpers"][dst]["matches"] and names.setdefault(addr, name) == name,
                    "primary comparison")
    return names


def check(image, names, addr, row):
    name, fields = row["name"], row["fields"]
    require((name == names[addr] if addr != DEFAULT else signature(name) == signature(names[addr])),
            "type")
    raw = bytes.fromhex(row["body"])
    size = image.fdes[addr]["end"] - addr
    require(len(raw) == size, "extent")
    native = image.body(addr, size)
    mask = V["fields"](raw, fields)
    require(all(x == y or i in mask for i, (x, y) in enumerate(zip(raw, native, strict=True))),
            "fixed bytes")
    require(row["unwind"] == pack(image.frame(addr)), "unwind")
    expected = [2, 9, 2, 9] if addr in STEPS else [4, 9, 4, 2, 2, 9]
    if addr == DIGEST:
        expected = [4, 4, 4, 4, 9, 4, 4, 2, 2, 9, 4]
    require([f[1] for f in fields] == expected, "relocation kinds")
    ends = {i.address+i.size: i for i in CLEAN["decode"](raw).values()}
    dst = []
    for off, kind, _, symbol in fields:
        ins = ends.get(off+4)
        require(ins and ((kind == 4 and ins.bytes[0] == 0xe8 and ins.size == 5) or
                         (kind != 4 and ins.disp_size == 4 and ins.address+ins.disp_offset == off
                          and "[rip]" in ins.op_str)), "instruction field")
        dest = addr + off + 4 + struct.unpack_from("<i", native, off)[0]
        dst.append(dest)
        if kind == 2:
            record = row["data"][symbol]
            if addr in STEPS:
                require(dest in CLEAN["location_copies"](image, record), "navigation location")
            elif off in (272, 943):
                index = image._offset(".rodata", dest)
                require(record == "Out of bounds access" and
                        image.data[index:index+20] == record.encode(), "bounds")
            else:
                coordinates = (203, 49) if addr == DIGEST else (211, 63)
                require(record[1] == "base/src/lib.rs" and
                        struct.unpack("<QQII", bytes.fromhex(record[0])) == (0, 15, *coordinates),
                        "probe bounds location")
                require(ROUND["location"](image, dest) == ["entry.rs", 64, 17], "node bounds location")
    if addr in STEPS:
        require(all(fields[i][3].endswith("13unwrap_failed") and image.slots[dst[i]] == "0x1680c10"
                    for i in (1, 3)), "unwrap")
    elif addr == DIGEST:
        roles = ("9from_iter", "10dying_next", "16binary_search_by", "9from_iter", "memcmp",
                 "12insert_entry", "10insert_mut", "anon.", "anon.", "13expect_failed", "_Unwind_Resume")
        require(all(role in f[3] for role, f in zip(roles, fields, strict=True)), "digest roles")
        require(dst == [*CHILDREN[:4], 0x64DFB50, *CHILDREN[4:], 0x5EE15F, 0x642FAF0, 0x64DF770, 0x63F0A50]
                and all(a in image.fdes for a in CHILDREN) and image.slots[dst[9]] == "0x1680bd0",
                "digest destinations")
    else:
        require(dst == [0x26DD5F0, 0x64DF508, 0x24BCC30, 0x5EE15F, 0x642FAF0, 0x64DF770] and
                dst[0] in image.fdes and dst[2] in image.fdes and "12insert_entry" in fields[0][3]
                and "10insert_mut" in fields[2][3] and fields[1][3] == "memcpy" and
                fields[5][3].endswith("13expect_failed") and image.slots[dst[5]] == "0x1680bd0",
                "map insertion")
    print(hex(addr), size, "bytes,", size-len(mask), "fixed, unwind equal,", *map(hex, dst))


def main():
    image = uc.load_target()
    print(uc.SHA256)
    V["imports"](image)
    names = primary(image)
    rows = json.loads((HERE / "typed.json").read_bytes())
    if sys.argv[1:] == ["--rebuild"]:
        require(build(names) == rows, "rebuild")
    for addr, row in zip(TARGETS, rows, strict=True):
        check(image, names, addr, row)


if __name__ == "__main__":
    main()
