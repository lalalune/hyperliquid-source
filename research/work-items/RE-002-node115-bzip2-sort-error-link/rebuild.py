"""Recover libbzip2 sort/Huffman and its Rust error callback at measured VAs."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

NODE = ROOT / "artifacts/node/115/hl-node"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "72ebc2f1a417f01e1da30ef264ee86ae31d2dcd2d603ea283d3c244a883ca2a9"
OTHER = "225bff33b2141874fe80d71e07d6eec4f85c5c216453dd96388240f96e1acc14"
NAME = "bzip2-sys-0.1.12+1.0.8"
FORMATTER = "_RNvXs9_NtNtNtCsgEmfK2I1SDS_4core3fmt3num3implNtB9_7Display3fmt"
PANIC = "_RNvNtCsgEmfK2I1SDS_4core9panicking9panic_fmt"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sec(image, name):
    r, = (r for r in sections(image) if r["name"] == name)
    return r["address"], image[r["offset"]:r["offset"] + r["size"]]


def symbols(image):
    names = [r["name"] for r in sections(image)]
    _, strs = sec(image, ".strtab")
    _, symtab = sec(image, ".symtab")
    result = []
    for off, info, other, idx, value, size in struct.iter_unpack("<IBBHQQ", symtab):
        name = strs[off:strs.index(b"\0", off)].decode()
        result.append((name, names[idx] if idx < len(names) else None, value, size))
    return result


def relocs(image, name):
    _, data = sec(image, ".rela" + name)
    syms = symbols(image)
    return [(off, info & 0xffffffff, syms[info >> 32], add) for off, info, add in struct.iter_unpack("<QQq", data)]


def records(packet):
    return json.loads((PACKET.parent / packet / "census.json").read_bytes())["records"]


def unique(aligned_data, data, alignment):
    base, contents = aligned_data
    hits = []
    i = contents.find(data)
    while i >= 0:
        if (base + i) % alignment == 0:
            hits.append(base + i)
        i = contents.find(data, i + 1)
    addr, = hits
    return addr


def callback_va(dec_obj, text, dec_row):
    name = ".text.BZ2_decompress"
    base, target = text
    start, end = dec_row["start"], dec_row["end"]
    source = sec(dec_obj, name)[1]
    body = target[start - base:end - base]
    require(digest(source) == dec_row["source_body_sha256"] and digest(body) == dec_row["target_body_sha256"],
            "unqualified decompressor witness")
    calls = []
    for off, typ, sym, add in relocs(dec_obj, name):
        if sym[0] == "bz_internal_error":
            require(typ == 4 and add == -4 and body[off - 1] == 0xe8, "wrong error call")
            calls.append((start + off, start + off - add + struct.unpack_from("<i", body, off)[0]))
    va, = {v for _, v in calls}
    require(len(calls) >= 2, "insufficient error-call witnesses")
    return va, [a for a, _ in calls]


def link_c(args, tmp, unit, rows, placements, table):
    """Let GNU ld resolve original object relocations; vary only the error callee in the control."""
    output = tmp / (unit + ".elf")
    script = tmp / (unit + ".ld")
    commands = [f"{name} = {addr:#x};" for name, addr in placements.items()]
    commands.append("SECTIONS {")
    if table is not None:
        commands.append(f".incs {table:#x} : {{ *(.rodata.incs) }}")
    commands.extend(f".{r['symbol']} {r['start']:#x} : {{ *(.text.{r['symbol']}) }}" for r in rows)
    commands.extend(["/DISCARD/ : { *(*) }", "}"])
    script.write_text("\n".join(commands) + "\n", encoding="utf-8")
    subprocess.run([args.ld, "-T", script, "-o", output, tmp / (unit + ".globals.o")], check=True)
    return output.read_bytes()


def rust_body(obj, node, start):
    body_name = ".text.unlikely.bz_internal_error"
    _, raw = sec(obj, body_name)
    got_va, got = sec(node, ".got")
    ro = sec(node, ".rodata")
    data_va, data = sec(node, ".data.rel.ro")
    _, rela = sec(node, ".rela.dyn")
    relative = {v:a for v, kind, a in struct.iter_unpack("<QQq", rela) if kind == 8}
    std = {r["symbol"]:r["start"] for r in records("RE-002-node115-std-census") if r["symbol"] in (PANIC,FORMATTER)}
    got_slots = {}
    for sym, callee in std.items():
        slot, = [v for v, a in relative.items() if got_va <= v < got_va + len(got) and a == callee]
        got_slots[sym] = slot
    require(len(got_slots) == 2, "both sysroot GOT slots required")
    fixed, wrong = bytearray(raw), bytearray(raw)
    fields = []
    for off, typ, (sym, sect, sym_value, size), add in relocs(obj, body_name):
        if typ == 9 and sym in got_slots:
            role = sym
            dest = got_slots[sym]
        elif typ == 2 and sect.startswith(".rodata"):
            role = "format"
            extent = sec(obj, sect)[1][sym_value:sym_value + size]
            require(extent == b'\x13bz internal error: \xc0\x00', "format object changed")
            dest = unique(ro, extent, 1)
        elif typ == 2 and sect.startswith(".data.rel.ro"):
            role = "location"
            location = sec(obj, sect)[1]
            require(len(location) == 24, "unexpected Location type")
            (ptr, ptyp, (_, path_sect, path_offset, _), path_add), = relocs(obj, sect)
            require(ptr == 0 and ptyp == 1, "Location filename relocation")
            length, = struct.unpack_from("<Q", location, 8)
            path_start = path_offset + path_add
            path = sec(obj, path_sect)[1][path_start:path_start + length]
            path_va = unique(ro, path, 1)
            hits = [v for v, a in relative.items()
                    if a == path_va and data_va <= v < data_va + len(data) - 23
                    and data[v - data_va : v - data_va + 24] == location]
            if not hits:
                raise ValueError("source panic Location absent at target path")
            dest, = hits
        else:
            raise ValueError(f"unexpected Rust relocation: {typ} {sym}")
        require(add == -4 and raw[off:off + 4] == bytes(4), "unlinked RIP-relative field")
        struct.pack_into("<i", fixed, off, dest + add - (start + off))
        control = got_slots[FORMATTER] if role == PANIC else dest
        struct.pack_into("<i", wrong, off, control + add - (start + off))
        fields.append(dict(offset=off, type=typ, reference=role, destination=dest, addend=add))
    require(len(fields) == 4, "expected four Rust references")
    return bytes(fixed), bytes(wrong), fields


def rebuild(args, tmp):
    node = NODE.read_bytes()
    require(digest(node) == TARGET and digest(args.crate.read_bytes()) == CRATE, "input digest")
    with tarfile.open(args.crate, "r:gz") as archive:
        for filename in ("blocksort.c", "decompress.c", "huffman.c", "bzlib.h", "bzlib_private.h", "lib.rs"):
            member = NAME + ("/" if filename == "lib.rs" else "/bzip2-1.0.8/") + filename
            (tmp / filename).write_bytes(archive.extractfile(member).read())
    for unit in ("blocksort", "decompress", "huffman"):
        subprocess.run([args.cc, "-O3", "-fPIC", "-ffunction-sections", "-fdata-sections", "-DBZ_NO_STDIO",
                        "-D_FILE_OFFSET_BITS=64", "-c", tmp / (unit + ".c"), "-o", tmp / (unit + ".o")], check=True)
    require(digest(args.control_crate.read_bytes()) == OTHER, "negative-control archive digest")
    with tarfile.open(args.control_crate, "r:gz") as archive:
        control_src = archive.extractfile("bzip2-sys-0.1.13+1.0.8/lib.rs").read()
    rust_src = tmp / "lib.rs"
    source = rust_src.read_bytes()
    # Only the c_int and other C ABI aliases in the upstream wrapper require libc.
    (tmp / "Cargo.toml").write_text('[package]\nname="bz-error-probe"\nversion="0.0.0"\n'
                                    'edition="2021"\n[dependencies]\nlibc="=0.2.191"\n', encoding="utf-8")
    (tmp / "src").mkdir()
    (tmp / "src/lib.rs").touch()
    (tmp / "Cargo.lock").write_bytes((PACKET / "libc-probe.lock").read_bytes())
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-p", "libc",
                    "--manifest-path", tmp / "Cargo.toml", "--target-dir", tmp / "target"], check=True)
    libc, = (tmp / "target/release/deps").glob("liblibc-*.rlib")
    vendor_path = "/home/ubuntu/hl/code_Mainnet/z_vendor/bzip2-sys"
    rust = tmp / "error.o"
    for input_data, out in ((control_src, tmp / "control.o"), (source, rust)):
        rust_src.write_bytes(input_data)
        subprocess.run(["rustc", "+1.95.0", "--crate-type", "lib", "--crate-name", "bzip2_sys", "--edition=2015",
                        "-O", "-C", "panic=abort", "-A", "missing-abi", "--emit=obj", "--extern", f"libc={libc}",
                        "--remap-path-prefix", f"{tmp}={vendor_path}", rust_src, "-o", out], check=True)
    c_records = [r for r in records("RE-002-node115-vendor-census") if r["crate"] == "bzip2-sys"]
    witness, = (r for r in c_records if r["symbol"] == "BZ2_decompress")
    text_va, text = sec(node, ".text")
    callback, sites = callback_va((tmp / "decompress.o").read_bytes(), (text_va,text), witness)
    _, fde_records = eh_frame_records(node)
    fdes = {r["start"]:r for r in fde_records}
    ro = sec(node, ".rodata")
    lz4 = json.loads((PACKET.parent / "RE-002-node115-lz4hc-linked/linked-comparison.json").read_bytes())["constants"]
    plt = subprocess.check_output([args.objdump, "-d", "-j", ".plt", NODE], text=True)
    syms = {"bz_internal_error":callback}
    for sym in ("memset", "__stack_chk_fail"):
        hex_va, = re.findall(r"^([0-9a-f]+) <" + sym + r"@plt>:", plt, re.M)
        syms[sym] = int(hex_va,16)
    results, code = [], bytearray()
    table = None
    for unit in ("blocksort", "huffman"):
        obj = tmp / (unit + ".o")
        image = obj.read_bytes()
        rows = [r for r in c_records if r["member"].endswith("-" + unit + ".o")]
        bindings = {}
        for name, sect, off, _ in symbols(image):
            if sect == ".rodata.cst16" and name.startswith(".LC"):
                literal = sec(image, sect)[1][off:off+16]
                owners = [(k,v) for k,v in lz4.items() if ro[1][v-ro[0]:v-ro[0]+16] == literal and v % 16 == 0]
                if owners:
                    address, = {v for k,v in owners}
                else:
                    address = unique(ro, literal, 16)
                bindings[name] = address
        names = tmp / (unit + "-symbols")
        names.write_text("\n".join(bindings) + "\n", encoding="utf-8")
        promoted = tmp / (unit + ".globals.o")
        subprocess.run([args.objcopy, "--globalize-symbols=" + str(names), obj, promoted],check=True)
        incs = unique(ro, sec(image, ".rodata.incs")[1], 4) if unit == "blocksort" else None
        if incs is not None:
            table = incs
        placed = {**syms, **bindings}
        good = link_c(args,tmp,unit,rows,placed,incs)
        wrong = link_c(args,tmp,unit,rows,{**placed, "bz_internal_error":callback+1},incs)
        for r in rows:
            name, start, end = r["symbol"], r["start"], r["end"]
            _, raw = sec(image, ".text." + name)
            addr, linked = sec(good, "." + name)
            target = text[start - text_va:end - text_va]
            require(digest(raw) == r["source_body_sha256"] and raw == sec(promoted.read_bytes(),".text."+name)[1],
                    "unlinked source mismatch for "+name)
            require(addr == start and fdes[start]["end"] == end and target == linked
                    and digest(target) == r["target_body_sha256"], "function link mismatch for "+name)
            bad = sec(wrong, "." + name)[1]
            results.append(dict(id=f"node115-vendor-{start:x}", symbol=name, start=start, end=end, offset=len(code),
                                sha256=digest(linked), before_raw_equal_bytes=sum(a == b for a, b in zip(raw,target)),
                                wrong_callee_mismatch_bytes=sum(a != b for a, b in zip(bad,target))))
            code.extend(linked)
    rust_obj = rust.read_bytes()
    raw = sec(rust_obj, ".text.unlikely.bz_internal_error")[1]
    linked,bad,fields = rust_body(rust_obj,node,callback)
    old_obj = (tmp / "control.o").read_bytes()
    old_loc, = [s["name"] for s in sections(old_obj) if s["name"].startswith(".data.rel.ro.")]
    new_loc, = [s["name"] for s in sections(rust_obj) if s["name"].startswith(".data.rel.ro.")]
    _, wrong_location = sec(old_obj, old_loc)
    _, right_location = sec(rust_obj, new_loc)
    require(sec(old_obj, ".text.unlikely.bz_internal_error")[1] == raw and
            wrong_location[:16] == right_location[:16] and
            struct.unpack_from("<II",wrong_location,16) == (73,5) and
            struct.unpack_from("<II",right_location,16) == (74,5), "release control")
    try:
        rust_body(old_obj, node, callback)
    except ValueError as error:
        if str(error) != "source panic Location absent at target path":
            raise
    else:
        raise ValueError("unexpected match for 0.1.13 panic Location")
    require({r["symbol"] for r in results if r["wrong_callee_mismatch_bytes"]} ==
            {"fallbackSort.isra.0", "mainSort.isra.0", "BZ2_blockSort", "BZ2_hbMakeCodeLengths"},
            "wrong-callee control affected unexpected C functions")
    end = fdes[callback]["end"]
    target = text[callback-text_va:end-text_va]
    require(target == linked and bad != linked, "error callback positive or negative control")
    results.append(dict(id="node115-bzip2-internal-error",symbol="bz_internal_error",start=callback,end=end,
                        offset=len(code),sha256=digest(linked),before_raw_equal_bytes=sum(a == b for a, b in zip(raw,target)),
                        wrong_callee_mismatch_bytes=sum(a != b for a, b in zip(bad,target))))
    code.extend(linked)
    result = dict(target_sha256=TARGET,crate_sha256=CRATE,error_call_witnesses=sites,callback_fde=fdes[callback]["fde"],
                  shell_sort_increments=table,callback_relocations=fields,
                  control_version="0.1.13+1.0.8",control_line=73,target_line=74,records=results)
    return {"linked-code.bin":bytes(code),"linked-comparison.json":(json.dumps(result,indent=2)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--control-crate", type=Path, required=True)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--ld", required=True)
    parser.add_argument("--objcopy", required=True)
    parser.add_argument("--objdump", default="objdump")
    parser.add_argument("--output-dir", type=Path, help="write results instead of checking retained files")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, name + " changed")
        print(f"{digest(data)}  {name}")


if __name__ == "__main__":
    main()
