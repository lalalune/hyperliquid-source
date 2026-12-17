"""Rebuild and place the complete software FMA fallback from the Rust distribution."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

from compare import FALLBACK, PREFIX, ROOT, RUST_SRC, SYMBOLS, function
from compare_sources import Object
from keepalive_source115 import Image, TARGET_SHA, need, sha

PACKET = Path(__file__).resolve().parent
# Linked placements of the six scalar/vector constants. Contents of each
# complete SHF_MERGE entry are independently checked before applying fields.
RODATA = {".LCPI0_0":0x459360, ".LCPI0_1":0x4598e8, ".LCPI0_2":0x4595a8,
          ".LCPI0_3":0x459808, ".LCPI0_4":0x4559c0, ".LCPI0_5":0x450e70}


def compile_object(archive, scratch):
    need(sha(archive.read_bytes()) == RUST_SRC, "published rust-src archive digest")
    with tarfile.open(archive) as tar:
        tar.extractall(scratch, members=(m for m in tar.getmembers() if m.name.startswith(PREFIX)), filter="data")
    cmd = ["rustc", "+1.95.0", PREFIX+"compiler-builtins/src/lib.rs", "--edition=2024",
           "--target=x86_64-unknown-linux-gnu", "--crate-name=compiler_builtins", "--crate-type=rlib",
           "--cfg", 'feature="compiler-builtins"', "--cfg", "arch_enabled", "--cfg", "intrinsics_enabled",
           "--cfg", "f16_enabled", "--cfg", "f128_enabled", "--cfg", 'feature="mem"',
           "--cfg", "optimizations_enabled", "--cfg", 'feature="unstable-intrinsics"',
           "--cfg", 'feature="mem-unaligned"', "-Copt-level=3", "-Cdebuginfo=2", "-Ccodegen-units=256",
           "-Zunstable-options", "-Cforce-frame-pointers=non-leaf", "--cap-lints", "allow", "--emit=link",
           "--remap-path-prefix", f"{scratch}=/fallback-build", "-o", "libbuiltins.rlib"]
    subprocess.run(cmd, cwd=scratch, env={**os.environ, "RUSTC_BOOTSTRAP":"1"}, check=True)
    names = subprocess.check_output(["nm", "-A", "--defined-only", "--no-demangle", "libbuiltins.rlib"],
                                    cwd=scratch, text=True, stderr=subprocess.DEVNULL)
    row, = [line for line in names.splitlines() if line.endswith(FALLBACK) and " t " in line]
    member = row.split(":")[1]
    obj = Object(subprocess.check_output(["ar", "p", "libbuiltins.rlib", member], cwd=scratch))
    return obj, member, [arg.replace(str(scratch), "<scratch>") for arg in cmd]


def run(archive, output):
    version = subprocess.check_output(["rustc","+1.95.0","-vV"], text=True)
    need("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "compiler commit")
    with tempfile.TemporaryDirectory() as tmp:
        obj, member, command = compile_object(archive, Path(tmp))
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    need(sha(target)==TARGET_SHA,"node #115 digest")
    im = Image(target)
    ro_sec, = [s for s in im.secs if s["name"]==".rodata"]
    ro = target[ro_sec["offset"]:ro_sec["offset"]+ro_sec["size"]]
    symtab = obj.names.index(".symtab")
    symbols = obj.symbols(symtab)
    func = function(symbols,FALLBACK)
    body = obj.contents(func["section"])
    need(func["value"]==0 and func["size"]==len(body),"complete source FUNC")
    address = SYMBOLS[FALLBACK]
    end = address + len(body)
    need(im.fde_of(address)==(address,end),"matching FDE extent")
    linked = bytearray(body)
    controls = {}
    fields = []
    constants = {}
    for rel in obj.sh:
        if rel[1]!=4 or rel[7]!=func["section"]:
            continue
        need(rel[6]==symtab and rel[9]==24,"RELA table")
        for at in range(rel[4],rel[4]+rel[5],24):
            off, info, add = struct.unpack_from("<QQq",obj.data,at)
            sym = symbols[info>>32]
            owner = obj.sh[sym["section"]]
            width = owner[9]
            need(info & 0xffffffff == 2 and add == -4 and owner[2]&16 and width in (8,16),
                 "PC32 to mergeable fixed-width literal")
            need(body[off:off+4]==bytes(4),"source relocation field")
            name = sym["name"]
            dest = RODATA[name]
            const = obj.contents(sym["section"])[sym["value"]:sym["value"]+width]
            need(len(const)==width and ro_sec["address"] <= dest <= ro_sec["address"]+len(ro)-width and
                 im.read(dest,width)==const,"complete linked constant data")
            constants[name] = {"size":width, "bytes":const.hex(), "target_va":hex(dest),
                               "source_section":obj.names[sym["section"]], "source_section_offset":sym["value"]}
            struct.pack_into("<i",linked,off,dest+add-(address+off))
            fields.append({"offset":off,"kind":2,"addend":add,"source_symbol":name,"target_va":hex(dest)})
    need(len(fields)==12 and constants.keys()==RODATA.keys(),"all twelve fields and six data objects")
    cap = im.read(address,len(body))
    need(cap==linked,"every placed byte equal")
    controls["opcode_change_rejected"] = bytes([linked[0]^1])+linked[1:] != cap
    altered = bytearray(linked)
    first = fields[0]
    struct.pack_into("<i",altered,first["offset"],RODATA[".LCPI0_1"]-4-(address+first["offset"]))
    controls["wrong_constant_rejected"] = altered != cap
    need(all(controls.values()),"controls")
    if output:
        output.write_bytes(linked)
    else:
        need((PACKET/"fallback.bin").read_bytes()==linked,"retained placed output")
    return {"target_sha256":TARGET_SHA,"source_archive_sha256":RUST_SRC,"compiler":version.splitlines(),
            "command":command,"environment":{"RUSTC_BOOTSTRAP":"1"},"member":member,"symbol":func["name"],
            "start":hex(address),"end":hex(end),"source_body_sha256":sha(body),"source_hex":body.hex(),
            "placed_sha256":sha(linked),"raw_equal_bytes":sum(a==b for a,b in zip(body,cap,strict=True)),
            "bytes":len(body),"placed_equal_bytes":len(linked),"constants":constants,
            "relocations":fields,"controls":controls}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    parser.add_argument("--emit-placed",type=Path)
    args=parser.parse_args()
    print(json.dumps(run(args.archive.resolve(),args.emit_placed),sort_keys=True,indent=2))
