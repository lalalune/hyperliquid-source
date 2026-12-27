"""RE-001 #3914. Compare the typed exchange vote iterators and outer entry."""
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
TARGETS = (*STEPS, DEFAULT)


def signature(name):
    return re.sub(r"Cs[a-zA-Z0-9]+_(?=4base|20signature_pair_probe)", "Cs_", name)


def pack(frame):
    return {k: v.hex() if isinstance(v, bytes) else json.loads(json.dumps(v))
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


def iterators(cwd, out):
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0",
               CARGO_BUILD_JOBS="2", CARGO_HOME=str(out / "home"),
               RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -Ccodegen-units=4")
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
    return [found[a] for a in addresses]


def build(names):
    result = []
    for builder, addresses in ((iterators, STEPS), (entries, (DEFAULT,))):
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
    require((name == names[addr] if addr in STEPS else signature(name) == signature(names[addr])),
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
            elif off == 272:
                index = image._offset(".rodata", dest)
                require(record == "Out of bounds access" and
                        image.data[index:index+20] == record.encode(), "bounds")
            else:
                require(record[1] == "base/src/lib.rs" and
                        struct.unpack("<QQII", bytes.fromhex(record[0])) == (0, 15, 211, 63),
                        "probe bounds location")
                require(ROUND["location"](image, dest) == ["entry.rs", 64, 17], "node bounds location")
    if addr in STEPS:
        require(all(fields[i][3].endswith("13unwrap_failed") and image.slots[dst[i]] == "0x1680c10"
                    for i in (1, 3)), "unwrap")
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
