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
from byte_progress import compare
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-002-node115-sysroot-residual-census"
INPUTS = {
    "census.json": "38e8cb00c4889f5e9a790219ffca0b1b254549331307ac4f1e3940e05816acdf",
    "harnesses/rsc6_nodeops_m/m5s4c5/src/lib.rs": "2b99915ed3b389649d91a86144cf3d89109db0856fe0ed532782a1790794c872",
    "harnesses/rsc6_nodeops_m/mas4c8/src/lib.rs": "296f401f327b5ca1ee86bb5911b6369f42f2c80e975d715aa334a68b1448c5cd",
    "harnesses/rsc6_nodeops_m/mas12c7/src/lib.rs": "adc6fb7bc267ad8453b28a6dfc58d9db4c10408f5a5354a3f43682196f930e5f",
    "harnesses/rsc6_nodeops_k/l4/src/lib.rs": "74726a270f49e1e54834f4edd9fbeef6b63aa56305278ed1d5f7f19f95c42e9f",
}
INPUT = "d86c4605c4e06ddd5222e4ef0a90347ffe768fc71b9908ec524a317dd606879c"
EXCLUDE = {0x4e69400, 0x26cb640, 0x26cb6c0, 0x26d1de0, 0x26d2df0, 0x43755e0, 0x53eb040, 0x53dd8e0, 0x53e07e0}
ROLES = ("median3_rec", "sort4_stable", "insert_tail", "insertion_sort_shift_left")


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(path, units):
    path.mkdir(parents=True, exist_ok=False)
    command = ["rustc", "+1.95.0", "--crate-name", "node115_keys", "--edition=2021",
               "--crate-type=lib", "--target", "x86_64-unknown-linux-gnu", "-C", "opt-level=3",
               "-C", "overflow-checks=yes", "-C", "symbol-mangling-version=v0",
               "-C", f"codegen-units={units}", "--emit=obj"]
    subprocess.run(command+["--out-dir", str(path.resolve()), "keys.rs"], cwd=PACKET, check=True)
    methods = {}
    for member in sorted(path.glob("*.o")):
        elf = ELFFile(BytesIO(member.read_bytes()))
        require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "release object")
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or "4core5slice4sort6shared" not in s.name:
                continue
            roles = [key for key in ROLES if str(len(key))+key in s.name]
            if not roles:
                continue
            role, = roles
            keys = ["key1", "key4", "key5", "key7", "address", "reference", "scalar", "signed", "unsigned"]
            if "6Triple" in s.name:
                key = "triple"
            elif "Ahj4_NvY" in s.name:
                key = "bytes"
            else:
                key, = [key for key in keys if str(len(key))+key+"0E" in s.name]
            idx = s["st_shndx"]
            sec = elf.get_section(idx)
            code = sec.data()
            require(s["st_value"] == 0 and s["st_size"] == len(code) and sec["sh_flags"] & 4,
                    "complete object function")
            address_call = units == 4 and key == "address" and role == "insertion_sort_shift_left"
            fields = []
            for sec in elf.iter_sections():
                if sec["sh_type"] not in ("SHT_RELA", "SHT_REL") or sec["sh_info"] != idx:
                    continue
                for r in sec.iter_relocations():
                    symbol = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
                    j = r["r_offset"]
                    if address_call:
                        require("11insert_tail" in symbol.name and "7address0E" in symbol.name, "address tail")
                    else:
                        require(symbol.name == s.name, "recursive reference")
                    require((r["r_info_type"], r["r_addend"]) == (4, -4)
                            and code[j:j+4] == bytes(4), "PLT32 field")
                    fields.append(dict(offset=j, kind=4, addend=-4, width=4, symbol=symbol.name))
            expected = 3 if units == 4 and role == "median3_rec" else int(address_call)
            require(len(fields) == expected, "field count")
            require((role, key) not in methods, "one symbol per role and key")
            methods[role, key] = (code, dict(member=member.name, role=role, key=key, symbol=s.name,
                                              codegen_units=units, relocations=fields))
    require(len(methods) == (26 if units == 1 else 29), "complete candidate set")
    return [methods[key] for key in sorted(methods)]


def calls(text, starts, frames, census):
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
            if caller in census and caller != destination:
                prior = census[caller]
                field = dict(offset=site-caller+1, width=4, kind=4, addend=-4)
                require(end == prior["end"] and digest(body) == prior["target_body_sha256"]
                        and field in prior["relocations"], "caller extent, hash and relocation")
                require("sort::" in prior["generic"] or
                        "BTreeMap<hl_n6mas0c7_lib::standin::K3, [u64; 4: usize]>" in prior["demangled"],
                        "sort or four-word collection caller")
                item.update(harness=prior["harness"], generic=prior["demangled"], original_field=field)
            refs[destination].append(item)
            break
    return refs


def results(args):
    require(digest((PACKET/"keys.rs").read_bytes()) == INPUT, "Rust input")
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "rustc revision")
    methods = [s for n in (1, 4) for s in compiler(args.build/str(n), n)]
    for name, expected in INPUTS.items():
        require(digest((args.prior/PRIOR/name).read_bytes()) == expected, "prior input")
    census = json.loads((args.prior/PRIOR/"census.json").read_bytes())
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET == census["target"]["sha256"], "node #115")
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    base = text["sh_offset"] - text["sh_addr"]
    bodies = defaultdict(list)
    lengths = {len(code) for code, _ in methods}
    for v, f in sorted(frames.items()):
        if f["end"]-v in lengths:
            bodies[image[base+v:base+f["end"]]].append(v)
    exact = defaultdict(list)
    sections = bytearray()
    for i, (code, info) in enumerate(methods):
        sites = bodies.get(code, [])
        require(not sites or not info["relocations"], "raw section")
        info.update(offset=len(sections), bytes=len(code), sha256=digest(code), matches=sites)
        sections.extend(code)
        for v in sites:
            exact[v].append(i)
    require(EXCLUDE <= exact.keys(), "known prior hits")
    starts = exact.keys()-EXCLUDE
    refs = calls(text, starts, frames, {r["start"]: r for r in census["records"]})
    records, blob = [], bytearray()
    outside = prior = 0
    for v in sorted(starts):
        code, info = methods[exact[v][0]]
        native = image[base+v:base+frames[v]["end"]]
        require(code == native and digest(code) == digest(native), "direct comparison")
        require(all(methods[i][1]["key"] == info["key"] and methods[i][1]["role"] == info["role"]
                    for i in exact[v]), "ambiguous key or method")
        same_size = {i: compare(other, native, []) for i, (other, proof) in enumerate(methods)
                     if len(other) == len(native) and not proof["relocations"] and i not in exact[v]}
        require(all(not r["raw_equal"] for r in same_size.values()), "other compiler controls")
        for i in range(len(code)*8):
            bad = bytearray(code)
            bad[i//8] ^= 1 << (i%8)
            require(bad != native and digest(bad) != digest(native), "bit control")
        require(code[:-1] != native and code+b"\x00" != native, "extent controls")
        direct = [x for x in refs[v] if x["caller"] != v]
        require(direct and len(refs[v])-len(direct) == (3 if info["role"] == "median3_rec" else 0),
                "direct and recursive calls")
        outside += len(direct)
        prior += sum("original_field" in x for x in direct)
        records.append(dict(id=f"node115-sort-keys-raw-{v:x}", start=v, end=v+len(code), dependency="rust-core",
                            fde=frames[v]["fde"], source_body_sha256=digest(code), target_body_sha256=digest(native),
                            source_offset=len(blob), bytes=len(code), raw_equal_bytes=len(code), relocation_bytes=0,
                            role=info["role"], key=info["key"], symbol=info["symbol"], compiler_sections=exact[v],
                            alternatives=same_size, calls=refs[v]))
        blob.extend(code)
    require((len(records), len(blob), outside, prior) == (27, 12864, 53, 20), "scope")
    report = dict(target_sha256=TARGET, source_sha256=INPUT, inputs=INPUTS, records=records, excluded=sorted(EXCLUDE),
                  candidates=[m for _, m in methods], candidates_sha256=digest(sections), bodies_sha256=digest(blob))
    return {"bodies.bin": bytes(blob), "candidates.bin": bytes(sections),
            "records.json": (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in results(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, "27 FDEs 12864/12864 raw bytes, 53 outside calls, 20 original fields, zero placements")
