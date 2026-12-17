"""Compare complete compiler outputs to node #115 without any placement or normalization."""
import argparse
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
V = 0x26cd140
ID = "node115-i3929-hse2-26cd140"
PRIOR = "RE-002-i3929-harness-same-extent-wave2"
ARCHIVES = {
    "bodies.bin": "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0",
    "census.json": "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2",
}
INPUT = "adf2ed783fe5e4bc0b6a896ebf176eba119ebadb3e67a94bb40f44ca42a24628"
CALLS = {
    V: {0x23a7ff0: 0x23a812e, 0x23baff0: 0x23bb112, 0x2da8590: 0x2da86e1},
    0x4375920: {0x388ecd0: 0x388edf2, 0x3cc0730: 0x3cc0881},
    0x53ec110: {0x4dae800: 0x4dae951, 0x5167840: 0x516797e, 0x516e000: 0x516e122},
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(path, units):
    path.mkdir(parents=True, exist_ok=False)
    command = ["rustc", "+1.95.0", "--crate-name", "node115_sort", "--edition=2021",
               "--crate-type=lib", "--target", "x86_64-unknown-linux-gnu", "-C", "opt-level=3",
               "-C", "overflow-checks=yes", "-C", "symbol-mangling-version=v0",
               "-C", f"codegen-units={units}", "--emit=obj"]
    subprocess.run(command+["--out-dir", str(path.resolve()), "rows.rs"], cwd=PACKET, check=True)
    methods = {}
    for member in sorted(path.glob("*.o")):
        elf = ELFFile(BytesIO(member.read_bytes()))
        require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "release object")
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or "25insertion_sort_shift_left" not in s.name:
                continue
            role, = [role for role in ("order", "prior", "ascending", "signed") if role+"0E" in s.name]
            idx = s["st_shndx"]
            sec = elf.get_section(idx)
            code = sec.data()
            require(s["st_value"] == 0 and s["st_size"] == len(code) and sec["sh_flags"] & 4,
                    "full symbol")
            require(not any(rel["sh_type"] in ("SHT_RELA", "SHT_REL") and rel["sh_info"] == idx
                            for rel in elf.iter_sections()), "no fields")
            require(role not in methods, "unique projection")
            methods[role] = (code, dict(member=member.name, symbol=s.name, codegen_units=units))
    require(set(methods) == {"order", "prior", "ascending", "signed"}, "all key projections")
    return methods


def results(args):
    require(digest((PACKET/"rows.rs").read_bytes()) == INPUT, "Rust input")
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in version and
            "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    builds = {n: compiler(args.build/str(n), n) for n in (1,4)}
    raw = {}
    for name, expected in ARCHIVES.items():
        data = (args.prior/PRIOR/name).read_bytes()
        require(digest(data) == expected, name)
        raw[name] = data
    census = json.loads(raw["census.json"])
    index, prior = next((i, r) for i, r in enumerate(census["records"]) if r["id"] == ID)
    start = prior["source_offset"]
    old = raw["bodies.bin"][start:start+prior["source_body_len"]]
    require(old == builds[4]["prior"][0] and digest(old) == prior["source_body_sha256"] and
            not prior["relocations"], "prior reproduction")
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET == census["target_sha256"], "node #115")
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    base = text["sh_offset"] - text["sh_addr"]
    target = image[base+V:base+frames[V]["end"]]
    require(len(target) == 238 and prior["start"] == V and prior["end"] == frames[V]["end"] and
            digest(target) == prior["target_body_sha256"], "complete .text extent")
    code, source = builds[4]["order"]
    require(target == code and digest(target) == digest(code), "all bytes")
    require({v for v, f in frames.items() if f["end"] == v+238 and image[v+base:v+base+238] == code} == set(CALLS),
            "complete exact cohort")
    blob, controls = bytearray(), []
    for n, build in builds.items():
        for role, (body, info) in sorted(build.items()):
            if n == 4 and role == "order":
                continue
            require(body != target, "control")
            result = compare(body, target, []) if len(body) == len(target) else None
            if n == 4 and role == "prior":
                require(result["raw_equal_bytes"] == 224 == prior["raw_equal_bytes"] and
                        result["raw_difference_offsets"] == [98,100,101,109,110,111,112,194,196,198,206,207,208,210],
                        "prior comparison")
            controls.append(dict(**info, role=role, length=len(body), source_offset=len(blob),
                                 source_body_sha256=digest(body), comparison=result))
            blob.extend(body)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    records = []
    for v, witnesses in CALLS.items():
        native = image[base+v:base+frames[v]["end"]]
        require(native == code and digest(native) == digest(code), "complete unmodified match")
        callers = []
        for addr, site in witnesses.items():
            body = image[base+addr:base+frames[addr]["end"]]
            inst, = [i for i in md.disasm(body, addr) if i.address == site]
            require(inst.mnemonic == "call" and inst.size == 5 and inst.bytes[0] == 0xe8 and
                    site+5+struct.unpack_from("<i", inst.bytes, 1)[0] == v, "direct caller")
            callers.append(dict(start=addr, site=site, end=frames[addr]["end"], sha256=digest(body)))
        for i in range(8*len(code)):
            bad = bytearray(code)
            bad[i//8] ^= 1 << (i%8)
            require(bad != native and digest(bad) != digest(native), "bit control")
        require(code[:-1] != native and code+b"\x00" != native, "extent controls")
        identity = ID if v == V else f"node115-insertion-order-raw-{v:x}"
        row = dict(id=identity, start=v, end=v+len(code), dependency="rust-core", fde=frames[v]["fde"],
                   source_body_sha256=digest(code), target_body_sha256=digest(native), source_offset=0,
                   bytes=len(code), comparison=compare(code, native, []), relocations=[], callers=callers, **source)
        if v == V:
            row.update(prior_index=index, prior_source_sha256=digest(old), prior_symbol=prior["source_symbol"])
        records.append(row)
    report = dict(target_sha256=TARGET, inputs=ARCHIVES, source_sha256=INPUT,
                  records=records, controls=controls, controls_sha256=digest(blob), bodies_sha256=digest(code))
    return {"bodies.bin": code, "alternatives.bin": bytes(blob),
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
    print(TARGET, ID, "3 FDEs 714/714 unmodified bytes, prior 224/238, eight outside calls, zero relocations")
