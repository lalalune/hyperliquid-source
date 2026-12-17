"""Compare complete compiler outputs to node #115 without any placement or normalization."""
import argparse
from bisect import bisect_right
from collections import defaultdict
import re
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INPUT = "ed71ece715fffeea2f19a528f21059484145b2a62b28895cef1e07878d7c097d"
EXPECTED = {0x2e2fad0, 0x46f31b0, 0x54294a0}
CALLERS = {
    0x26f81a0: "0096f3ce150bf010e7556fe8a4e1e95194bdba9e9dc781127b3b98c1fdc2a064",
    0x293a3a0: "34eacf3bf700b86c9e49603663f818dd3c93adfc512eecdf490c3a4de9cc3f97",
    0x37b9d30: "a55026c04011f83dce728d3659333c09a4db2f8278be6eb0a583c34bb840af50",
    0x3d2a730: "f0aa56f2c8f40e014f7117ac61565c63891853a5cef33018d91c2cdea7c709d0",
    0x4e0a200: "78552da5f39f96a1374e0d0e82b33ac8e4b2d7bc8d62e23c8120e0fbfa963ce2",
    0x4ef64c0: "1a46218bc50d7a9c5f1e5b5ad2d15512d06d2f6c1fe22f9924df0005392f620c",
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(path):
    path.mkdir(parents=True, exist_ok=False)
    command = ["rustc", "+1.95.0", "--crate-name", "slice_probe", "--edition=2024",
               "--crate-type=lib", "--target", "x86_64-unknown-linux-gnu", "-C", "opt-level=3",
               "-C", "overflow-checks=yes", "-C", "symbol-mangling-version=v0",
               "-C", "codegen-units=1", "--emit=obj"]
    subprocess.run(command+["--out-dir", str(path.resolve()), "slice.rs"], cwd=PACKET, check=True)
    obj = ELFFile(BytesIO((path/"slice_probe.o").read_bytes()))
    require(obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL", "release object")
    members = {}
    for sym in obj.get_section_by_name(".symtab").iter_symbols():
        if sym["st_info"]["type"] != "STT_FUNC" or "17equal_same_length" not in sym.name:
            continue
        require("4core5slice3cmp" in sym.name and "14SlicePartialEq" in sym.name, "core method")
        key, = [k for k in ("Record", "Small", "Ordered") if str(len(k))+k in sym.name]
        idx = sym["st_shndx"]
        sec = obj.get_section(idx)
        code = sec.data()
        require(not sym["st_value"] and sym["st_size"] == len(code) and sec["sh_flags"] & 4,
                "whole function section")
        require(not any(s["sh_type"] in ("SHT_REL", "SHT_RELA") and s["sh_info"] == idx
                        for s in obj.iter_sections()), "relocations")
        require(key not in members and len(code) == (103 if key == "Ordered" else 93), "projection")
        members[key] = code, dict(symbol=sym.name, key=key, relocations=[])
    require(set(members) == {"Record", "Small", "Ordered"}, "probe count")
    return [members[k] for k in sorted(members)]


def calls(text, starts, frames):
    data = text.data()
    base = text["sh_addr"]
    order = sorted(frames)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = defaultdict(list)
    for m in re.finditer(rb"\xe9", data):
        if m.end()+4 > len(data):
            continue
        destination = base+m.end()+4+struct.unpack_from("<i", data, m.end())[0]
        if destination not in starts:
            continue
        site = base+m.start()
        caller = order[bisect_right(order, site)-1]
        end = frames[caller]["end"]
        if not caller <= site < end:
            continue
        body = data[caller-base:end-base]
        insns = list(md.disasm_lite(body, caller))
        for i, (addr, size, mnemonic, _) in enumerate(insns):
            if addr != site or size != 5 or mnemonic != "jmp":
                continue
            prefix = [(m, op) for _, _, m, op in insns[max(0, i-11):i]]
            while prefix and prefix[-1][0] in ("pop", "add"):
                prefix.pop()
            require(len(prefix) >= 5 and prefix[-5:-3] == [
                ("mov", "rdx, qword ptr [rdi + 0x18]"),
                ("cmp", "rdx, qword ptr [rsi + 0x18]"),
            ] and prefix[-3][0] == "jne" and prefix[-2:] == [
                ("mov", "rsi, qword ptr [rsi + 0x10]"),
                ("mov", "rdi, qword ptr [rdi + 0x10]"),
            ], "length check and payloads")
            refs[destination].append(dict(caller=caller, site=site, caller_sha256=digest(body),
                                          unequal_branch=int(prefix[-3][1], 16)))
    return refs


def results(args):
    require(digest((PACKET/"slice.rs").read_bytes()) == INPUT, "Rust probe")
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in version and
            "LLVM version: 22.1.2" in version, "toolchain")
    methods = compiler(args.build)
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "node #115")
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    base = text["sh_offset"]-text["sh_addr"]
    bodies = defaultdict(list)
    lengths = {len(code) for code, _ in methods}
    for v, f in sorted(frames.items()):
        if f["end"]-v in lengths:
            bodies[image[base+v:base+f["end"]]].append(v)
    exact = defaultdict(list)
    sections = bytearray()
    for i, (code, info) in enumerate(methods):
        sites = bodies.get(code, [])
        require(not sites or not info["relocations"], "unmodified match")
        info.update(offset=len(sections), bytes=len(code), sha256=digest(code), matches=sites)
        sections.extend(code)
        for v in sites:
            require(info["key"] == "Record" and len(code) == 93, "negative projection")
            exact[v].append(i)
    require(exact.keys() == EXPECTED, "all full-body matches")
    refs = calls(text, exact, frames)
    witnesses = {r["caller"]: r["caller_sha256"] for rows in refs.values() for r in rows}
    require(witnesses == CALLERS and all(len(refs[v]) == 2 for v in EXPECTED), "six tail jumps")
    records, blob = [], bytearray()
    for v in sorted(exact):
        code, info = methods[exact[v][0]]
        native = image[base+v:base+frames[v]["end"]]
        require(code == native and digest(code) == digest(native), "raw equality")
        small, = [data for data, meta in methods if meta["key"] == "Small"]
        mismatch = [i for i, (x, y) in enumerate(zip(small, native)) if x != y]
        require(len(small) == len(native) and mismatch[0] == 41, "equal-extent control")
        for i in range(len(code)*8):
            bad = bytearray(code)
            bad[i//8] ^= 1 << (i%8)
            require(bad != native and digest(bad) != digest(native), "bit control")
        require(code[:-1] != native and code+b"\x00" != native, "extent controls")
        records.append(dict(id=f"node115-slice-equality-raw-{v:x}", start=v, end=v+len(code), dependency="rust-core",
                            fde=frames[v]["fde"], source_body_sha256=digest(code), target_body_sha256=digest(native),
                            source_offset=len(blob), bytes=len(code), raw_equal_bytes=len(code), relocation_bytes=0,
                            key=info["key"], symbol=info["symbol"], compiler_sections=exact[v], small_mismatch=mismatch,
                            calls=refs[v]))
        blob.extend(code)
    require(len(blob) == 279, "extent total")
    report = dict(target_sha256=TARGET, source_sha256=INPUT, records=records, candidates=[m for _, m in methods],
                  candidates_sha256=digest(sections), bodies_sha256=digest(blob))
    return {"bodies.bin": bytes(blob), "candidates.bin": bytes(sections),
            "records.json": (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in results(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, "3 FDEs 279/279 raw bytes, no relocations, 6 checked callers, 2 rejected layouts")
