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
INPUT = "f6fdc21264d6480ba6a52afe81298a123a54f5d2a99f1be730f07fa57e8b8b6b"
EXPECTED = {
    0x26cbc00: ("limbs", 323),
    0x43733a0: ("limbs", 323),
    0x53e9410: ("limbs", 323),
    0x26ceb80: ("endpoint", 996),
}
CALLERS = {
    0x23a5350: "a8648e2d66c062bd7200f631b2f29d16eda791c9a62c7fa60c45cd002db2619f",
    0x23a5800: "8e46500c93bbac7476f38965de5e874ba48960d9d409327746d06dab5bb215c4",
    0x387f370: "ab4a909a0bd08efabd5aa003c02bbb5f564197f2068a96874214ef45ce54d5e4",
    0x516be10: "fe8c6c878e466ac22e67425e5e6c3bf5e45f001cdd7b6e980174b864bc17b737",
    0x516a430: "d6babf3c50498a4751300e53b57c21b05c9891c86a572845be33275488b7e9ac",
    0x23ad430: "804771632f36a315b2c156194a5c5fd9bed71b75373400d2d5e651c0b4ddcdeb",
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(path, units, inline):
    path.mkdir(parents=True, exist_ok=False)
    command = ["rustc", "+1.95.0", "--crate-name", "node115_map_order", "--edition=2021",
               "--crate-type=lib", "--target", "x86_64-unknown-linux-gnu", "-C", "opt-level=3",
               "-C", "overflow-checks=yes", "-C", "symbol-mangling-version=v0",
               "-C", f"codegen-units={units}", "--emit=obj"]
    if inline:
        command.append("-Cllvm-args=--inline-threshold=900")
    subprocess.run(command+["--out-dir", str(path.resolve()), "map.rs"], cwd=PACKET, check=True)
    methods = {}
    for member in sorted(path.glob("*.o")):
        elf = ELFFile(BytesIO(member.read_bytes()))
        require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "release object")
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or "4core5slice4sort6shared9smallsort25insertion_sort_shift_left" not in s.name:
                continue
            key, = [k for k in ("limbs", "arrays", "portable", "endpoint") if str(len(k))+k+"0E" in s.name]
            idx = s["st_shndx"]
            sec = elf.get_section(idx)
            code = sec.data()
            require(s["st_value"] == 0 and s["st_size"] == len(code) and sec["sh_flags"] & 4,
                    "complete function")
            fields = []
            for section in elf.iter_sections():
                if section["sh_type"] not in ("SHT_REL", "SHT_RELA") or section["sh_info"] != idx:
                    continue
                for r in section.iter_relocations():
                    symbol = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
                    require((r["r_offset"], r["r_info_type"], r["r_addend"]) == (56, 4, -4)
                            and "11insert_tail" in symbol.name and key+"0E" in symbol.name
                            and code[56:60] == bytes(4), "unresolved tail")
                    fields.append(dict(offset=56, width=4, kind=4, addend=-4, symbol=symbol.name))
            require(len(fields) == int(len(code) == 77), "relocation count")
            require(key not in methods, "one symbol per projection")
            methods[key] = code, dict(member=member.name, symbol=s.name, key=key, codegen_units=units,
                                      inline_threshold=900 if inline else None, relocations=fields)
    require(set(methods) == ({"limbs", "arrays", "portable", "endpoint"} if units == 4 or inline
                             else {"limbs", "arrays", "portable"}), "complete probe")
    return [methods[k] for k in sorted(methods)]


def calls(text, starts, frames):
    data = text.data()
    base = text["sh_addr"]
    order = sorted(frames)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = defaultdict(list)
    for m in re.finditer(rb"\xe8", data):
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
        for addr, size, mnemonic, _ in md.disasm_lite(body, caller):
            if addr > site:
                break
            if addr != site or size != 5 or mnemonic != "call":
                continue
            item = dict(caller=caller, site=site, caller_sha256=digest(body))
            refs[destination].append(item)
            break
    return refs


def results(args):
    require(digest((PACKET/"map.rs").read_bytes()) == INPUT, "Rust probe")
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in version and
            "LLVM version: 22.1.2" in version, "toolchain")
    methods = []
    for n in (1, 4):
        for mode in ("base", "inline"):
            methods.extend(compiler(args.build/f"{n}-{mode}", n, mode == "inline"))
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
            require((info["key"], len(code)) == EXPECTED[v] and info["codegen_units"] == 4, "projection")
            exact[v].append(i)
    require(exact.keys() == EXPECTED.keys(), "all matches")
    refs = calls(text, exact, frames)
    witnesses = {r["caller"]:r["caller_sha256"] for rows in refs.values() for r in rows}
    require(all(witnesses.get(v) == pin for v, pin in CALLERS.items()), "six independent map callers")
    records, blob = [], bytearray()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for v in sorted(exact):
        code, info = methods[exact[v][0]]
        native = image[base+v:base+frames[v]["end"]]
        require(code == native and digest(code) == digest(native) and refs[v], "direct match and caller")
        borrows = [a-v for a, _, m, _ in md.disasm_lite(native, v) if m == "sbb"]
        if info["key"] == "limbs":
            require(len(exact[v]) == 2 and len(borrows) == 6, "two four-word comparisons")
        else:
            require(len(exact[v]) == 1 and info["inline_threshold"] == 900, "inlined endpoint")
        for i in range(len(code)*8):
            bad = bytearray(code)
            bad[i//8] ^= 1 << (i%8)
            require(bad != native and digest(bad) != digest(native), "bit control")
        require(code[:-1] != native and code+b"\x00" != native, "extent controls")
        records.append(dict(id=f"node115-map-order-raw-{v:x}", start=v, end=v+len(code), dependency="rust-core",
                            fde=frames[v]["fde"], source_body_sha256=digest(code), target_body_sha256=digest(native),
                            source_offset=len(blob), bytes=len(code), raw_equal_bytes=len(code), relocation_bytes=0,
                            key=info["key"], symbol=info["symbol"], compiler_sections=exact[v], borrow_offsets=borrows,
                            calls=refs[v]))
        blob.extend(code)
    require(len(blob) == 1965, "extent total")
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
    print(TARGET, "4 FDEs 1965/1965 raw bytes, 15 compiler sections, zero placements")
