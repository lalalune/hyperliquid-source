"""Static #115 pretty Stake comparison using original Rust ThinLTO objects."""
import argparse
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x4225C80, 0x4225EBD
VENDOR = ROOT / "src/node-runtime/vendor"
JSON_PATH = "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
# Independent expectations for the order, ELF types and targets of the fields.
ORDER = ("e", "entry", "t", "entry", "memcpy", "reserve", "syntax",
         "reserve", "reserve", "reserve", "begin", "add", "end", "sub")
SYMBOLS = {
    "entry": (4, 0x46505B0, r"_ZN10serde_core3ser12SerializeMap15serialize_entry17h[0-9a-f]{16}E"),
    "reserve": (4, 0x43BD910, r"_ZN5alloc7raw_vec20RawVecInner\$LT\$A\$GT\$7reserve21do_reserve_and_handle17h[0-9a-f]{16}E"),
    "syntax": (9, 0x64E0B08, r"_ZN10serde_json5error5Error6syntax17h[0-9a-f]{16}E"),
    "memcpy": (9, 0x64DF508, "memcpy"),
    "add": (9, 0x64DF520, r"_RNvNtNtCs\w+_4core9panicking11panic_const24panic_const_add_overflow"),
    "sub": (9, 0x64DF848, r"_RNvNtNtCs\w+_4core9panicking11panic_const24panic_const_sub_overflow"),
    "e": (2, 0x7C8770, r"\.rodata\.\.Lanon\.[a-f0-9]+\.\d+"),
    "t": (2, 0x7C842E, r"\.rodata\.\.Lanon\.[a-f0-9]+\.\d+"),
    "begin": (2, 0x6484888, r"\.data\.rel\.ro\.\.Lanon\.[a-f0-9]+\.\d+"),
    "end": (2, 0x6484870, r"\.data\.rel\.ro\.\.Lanon\.[a-f0-9]+\.\d+"),
}
RELATIVE = {"syntax": 0x5C54800, "add": 0x1681DA0, "sub": 0x1681E40,
            "begin": 0x449AD3, "end": 0x449AD3}


def extract(obj):
    syms = obj.get_section_by_name(".symtab")
    fn, = syms.get_symbol_by_name("pretty")
    code = obj.get_section(fn["st_shndx"])
    require(code.name == ".text.pretty" and fn["st_info"]["type"] == "STT_FUNC"
            and fn["st_value"] == 0 and fn["st_size"] == code.data_size, "source extent")
    rows = []
    for rel in obj.get_section_by_name(".rela.text.pretty").iter_relocations():
        sym = syms.get_symbol(rel["r_info_sym"])
        row = dict(offset=rel["r_offset"], width=4, kind=rel["r_info_type"],
                   addend=rel["r_addend"], symbol=sym.name)
        if row["kind"] == 2:
            sec = obj.get_section(sym["st_shndx"])
            require(sym["st_value"] == 0, "section symbol")
            row.update(symbol=sec.name, data=sec.data().hex())
            if sec.name.startswith(".data.rel.ro."):
                ptr, = obj.get_section_by_name(".rela" + sec.name).iter_relocations()
                name = syms.get_symbol(ptr["r_info_sym"])
                require((ptr["r_offset"], ptr["r_info_type"], ptr["r_addend"], name["st_value"])
                        == (0, 1, 0, 0), "Location pointer")
                path = obj.get_section(name["st_shndx"])
                require(path.name == ".rodata.str1.1", "path section")
                row["path"] = path.data().hex()
        rows.append(row)
    return code.data(), rows


def build(path, source):
    path.mkdir(exist_ok=True)
    for name in ("Cargo.lock", "Cargo.toml"):
        shutil.copyfile(HERE / name, path / name)
    (path / "probe.rs").write_text(source, encoding="utf-8")
    flags = f"--remap-path-prefix={VENDOR}/serde_json-1.0.154={JSON_PATH}"
    subprocess.run(["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
                    "--config", f'source.vendored.directory="{VENDOR}"', "build", "--release",
                    "--offline", "--locked", "--quiet", "--target-dir", path / "target"],
                   cwd=path, env=dict(os.environ, RUSTFLAGS=flags), check=True)
    archive = path / "target/release/libstake_pretty.a"
    found = []
    for name in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if ".stake_pretty." in name:
            obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", archive, name])))
            if obj.get_section_by_name(".text.pretty"):
                found.append(extract(obj))
    result, = found
    return result


def check(body, rows, target, read, dynamic, fdes):
    require(len(body) == len(target) == END - START and fdes[START] == END, "FDE")
    comparison = compare(body, target, rows)
    require(comparison["relocation_qualified"], "instructions")
    bindings = {}
    for role, row in zip(ORDER, rows, strict=True):
        kind, dest, pattern = SYMBOLS[role]
        off = row["offset"]
        require(row["addend"] == -4 and row["width"] == 4 and row["kind"] == kind
                and body[off:off+4] == bytes(4), "unplaced field")
        require(re.fullmatch(pattern, row["symbol"]), "symbol")
        actual = START + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(actual == dest, "destination")
        require(bindings.setdefault(row["symbol"], actual) == actual, "split symbol")
        if kind == 4:
            require(body[off-1] == 0xe8 and dest in fdes, "callee")
        if role in RELATIVE:
            ref = RELATIVE[role]
            require(dynamic[dest] == [8, "", ref], "relative")
            if kind == 9:
                require(ref in fdes, "GOT callee")
            else:
                location = bytes.fromhex(row["data"])
                line = 2022 if role == "begin" else 2032
                path = (JSON_PATH + "/src/ser.rs").encode()
                require(location == struct.pack("<QQII", 0, len(path), line, 9)
                        and read(dest, 24)[8:] == location[8:], "Location")
                require(bytes.fromhex(row["path"]) == path + b"\0" == read(ref, len(path)+1),
                        "Location path")
        elif role == "memcpy":
            require(dynamic[dest] == [6, "memcpy", 0], "memcpy slot")
        elif kind == 2:
            require(bytes.fromhex(row["data"]) == read(dest, 1) == role.encode(), "key")
    require(len(bindings) == len(set(bindings.values())) == len(SYMBOLS), "bijection")
    return dict(comparison=comparison, bindings=bindings, relocations=rows)


def reject(action, expected):
    try:
        action()
    except ValueError as exc:
        require(str(exc) == expected, str(exc))
    else:
        raise ValueError(f"accepted control: {expected}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact")
    print(HERE.name, SHA)
    fdes = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    elf = ELFFile(io.BytesIO(image))
    sections = [elf.get_section_by_name(s) for s in (".text", ".rodata", ".data.rel.ro")]

    def read(va, size):
        pos, = [s["sh_offset"] + va - s["sh_addr"] for s in sections
                if s["sh_addr"] <= va and va + size <= s["sh_addr"] + s["sh_size"]]
        return image[pos:pos+size]

    dynsym = elf.get_section_by_name(".dynsym")
    slots = {SYMBOLS[k][1] for k in (*RELATIVE, "memcpy")}
    dynamic = {}
    for rel in elf.get_section_by_name(".rela.dyn").iter_relocations():
        va = rel["r_offset"]
        if va in slots:
            require(va not in dynamic, "duplicate slot")
            symbol = dynsym.get_symbol(rel["r_info_sym"]).name
            dynamic[va] = [rel["r_info_type"], symbol, rel["r_addend"]]
    require(dynamic.keys() == slots, "missing slot")
    site = 0x4625C1D
    call = read(site, 5)
    require(0x4625830 <= site < fdes[0x4625830] and call[0] == 0xe8
            and site + 5 + struct.unpack("<i", call[1:])[0] == START, "caller")
    source = (HERE / "probe.rs").read_text(encoding="utf-8")
    raw, records = HERE / "body.bin", HERE / "records.json"
    target = read(START, END-START)

    def verify(candidate, fields, captured=target, links=dynamic):
        return check(candidate, fields, captured, read, links, fdes)

    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            body, rows = build(a, source)
            require((body, rows) == build(b, source), "independent builds")
            print("two fresh builds agree")
            for key in ("e", "t"):
                altered, changed = build(b, source.replace(f'rename = "{key}"', 'rename = "x"'))
                require(body == altered, "equal-code control")
                reject(lambda: verify(altered, changed), "key")
                print("rejected equal-code key replacement", key)
    else:
        body = raw.read_bytes()
        rows = json.loads(records.read_text(encoding="utf-8"))["relocations"]

    result = verify(body, rows)
    for row in rows:
        corrupt = bytearray(target)
        corrupt[row["offset"]] ^= 1
        reject(lambda: verify(body, rows, corrupt), "destination")
        bad = [dict(r) for r in rows]
        bad[rows.index(row)]["symbol"] += "_wrong"
        reject(lambda: verify(body, bad), "symbol")
    for slot in slots:
        changed = dict(dynamic)
        kind, symbol, addend = dynamic[slot]
        changed[slot] = [kind, symbol, addend ^ 1]
        reject(lambda: verify(body, rows, links=changed), "memcpy slot" if kind == 6 else "relative")
    for row in rows:
        if "path" in row:
            for field, reason in [("path", "Location path"), ("data", "Location")]:
                bad = [dict(r) for r in rows]
                bad[rows.index(row)][field] = row[field][:-2] + "ff"
                reject(lambda: verify(body, bad), reason)
    reject(lambda: verify(bytes([body[0] ^ 1]) + body[1:], rows), "instructions")
    print("rejected opcode flip, 14 displacements, 14 symbols, 6 dynamic slots and 4 Location changes")
    result.update(node115_sha256=SHA, start=START, end=END, source_sha256=digest(source.encode()),
                  target_sha256=digest(target), source_body_sha256=digest(body), dynamic=dynamic)
    data = json.dumps(result, indent=2) + "\n"
    if args.write:
        raw.write_bytes(body)
        records.write_text(data, encoding="utf-8")
    require(raw.read_bytes() == body and records.read_text(encoding="utf-8") == data, "packet drift")
    print(hex(START), hex(END), result["comparison"])


if __name__ == "__main__":
    main()
