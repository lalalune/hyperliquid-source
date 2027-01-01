#!/usr/bin/env python3
"""RE-007 #3916. Verify the reverse tier search without running the capture."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x38B4F80, 0x38B52FF
FILE = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
PANIC = "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed"
GOT = 0x64DF830
LOCATIONS = {0x646EBF0: (FILE, 546, 52), 0x646E170: (FILE, 166, 35)}
FIELDS = [(868, 2, 0x646EBF0), (874, 9, GOT), (883, 2, 0x646E170), (889, 9, GOT)]
SLOTS = {0x64E6DC0: 0x3C43150, 0x64E9500: START, 0x64E94F8: 0x38B4E20,
         GOT: 0x1680C10, **dict.fromkeys(LOCATIONS, 0x43A956)}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def cfi(frame):
    length, extent = struct.unpack_from("<I8xI", frame)
    require(length == 60 and extent == END - START and frame[16] == 4, "FDE header")
    require(len(frame) == length + 4, "FDE extent")
    return frame[21:]


def relas(elf, section):
    for sec in elf.iter_sections():
        if sec["sh_type"] != "SHT_RELA" or sec["sh_info"] != section:
            continue
        table = elf.get_section(sec["sh_link"])
        for r in sec.iter_relocations():
            yield (r["r_offset"], r["r_info_type"], r["r_addend"],
                   table.get_symbol(r["r_info_sym"]))


def location(elf, symbol):
    section = elf.get_section(symbol["st_shndx"])
    require(section.name.startswith(".data.rel.ro.") and symbol["st_value"] == 0,
            "Location reference")
    ptr, size, line, column = struct.unpack("<QQII", section.data())
    (offset, kind, addend, path), = relas(elf, symbol["st_shndx"])
    require((ptr, offset, kind) == (0, 0, 1), "Location file relocation")
    rodata = elf.get_section(path["st_shndx"])
    index = path["st_value"] + addend
    require(rodata.name.startswith(".rodata") and 0 <= index <= rodata.data_size - size,
            "file bounds")
    return (rodata.data()[index:index + size].decode(), line, column)


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_TARGET_DIR=str(tmp),
                   CARGO_INCREMENTAL="0", CARGO_ENCODED_RUSTFLAGS="")
        cmd = ["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked"]
        print("clean build", *cmd, flush=True)
        subprocess.run(cmd, check=True, cwd=HERE, env=env)
        archive = tmp / "release/librisk_tier_by_leverage.rlib"
        subprocess.run(["ar", "x", archive], check=True, cwd=tmp)
        obj, = tmp.glob("*.o")
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
    sym, = (s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if "16tier_by_leverage17h" in s.name and s["st_info"]["type"] == "STT_FUNC")
    idx = sym["st_shndx"]
    section = elf.get_section(idx)
    require(section.name == ".text." + sym.name and sym["st_value"] == 0
            and sym["st_size"] == section.data_size, "complete Rust symbol")
    fields = []
    for off, kind, addend, ref in relas(elf, idx):
        resolved = location(elf, ref) if kind == 2 else ref.name
        fields.append((off, kind, addend, resolved))
    pc, = (off for off, kind, addend, ref in relas(elf, elf.get_section_index(".eh_frame"))
           if ref["st_shndx"] == idx and (kind, addend, ref["st_value"]) == (2, 0, 0))
    frame = elf.get_section_by_name(".eh_frame").data()[pc-8:pc+56]
    return sym.name, section.data(), fields, cfi(frame)


def dest(base, body, offset):
    return base + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def check_caller(raw):
    base = 0x447FF66
    for site, slot in [(base, 0x64E6DC0), (0x447FF7B, 0x64E9500), (0x447FF91, 0x64E94F8)]:
        k = site - base
        require(raw[k:k+2] == b"\xff\x15" and dest(base, raw, k+2) == slot, "caller operand")
    require(raw[6:13] == bytes.fromhex("8bb424cc010000"), "32-bit request")
    require(raw[27:35] == bytes.fromhex("4889c14885c07511"), "null fallback")


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == SHA, "capture identity")
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f for f in eh_frame_records(data)[1]}
    for start, end in [(START, END), (0x447FE90, 0x44810CF), (0x38B4E20, 0x38B4F7A),
                       (0x3C43150, 0x3C432F4), (0x1680C10, 0x1680C29)]:
        require(fdes[start]["end"] == end, "node FDE")
        print("FDE", hex(start), hex(end))

    def read(name, va, length):
        section = elf.get_section_by_name(name)
        delta = va - section["sh_addr"]
        require(0 <= delta <= section.data_size - length, name + " bounds")
        pos = section["sh_offset"] + delta
        return data[pos:pos+length]

    slots = {}
    dyn = elf.get_section_by_name(".rela.dyn").data()
    for address, kind, value in struct.iter_unpack("<QQq", dyn):
        if address in SLOTS:
            require(kind == 8 and address not in slots, "unique RELATIVE")
            read(".data.rel.ro" if address in LOCATIONS else ".got", address, 8)
            slots[address] = value
    locations = {}
    for va in LOCATIONS:
        size, line, column = struct.unpack("<QII", read(".data.rel.ro", va+8, 16))
        locations[va] = (read(".rodata", slots[va], size).decode(), line, column)
    panic = read(".text", 0x1680C10, 25)
    require(panic[7:10] == b"\x48\x8d\x3d" and dest(0x1680C10, panic, 10) == 0x46E992
            and panic[14:19] == bytes.fromhex("be2b000000")
            and read(".rodata", 0x46E992, 43) == b"called `Option::unwrap()` on a `None` value",
            "unwrap_failed literal")
    caller = read(".text", 0x447FF66, 0x447FF9A - 0x447FF66)
    print("0x447ff66", caller.hex())
    frame = read(".eh_frame", fdes[START]["fde"], 64)
    return read(".text", START, END-START), slots, locations, caller, cfi(frame)


def compare(body, fields, source_cfi, node, slots, locations, caller, node_cfi):
    require(len(body) == len(node) == END - START, "body length")
    require(source_cfi == node_cfi, "CFI")
    require(slots == SLOTS, "RELATIVE destinations")
    require(locations == LOCATIONS, "target Locations")
    check_caller(caller)
    require(fields == [(o, k, -4, locations.get(va, PANIC)) for o, k, va in FIELDS],
            "object RELAs and referents")
    unmasked = set(range(len(body)))
    for off, _, va in FIELDS:
        require(body[off:off+4] == bytes(4), "placed operand")
        require(dest(START, node, off) == va, "wrong target displacement")
        unmasked.difference_update(range(off, off+4))
    require(all(body[i] == node[i] for i in unmasked), "instruction mismatch")
    return len(unmasked)


def controls(args):
    def reject(name, **changes):
        try:
            compare(**{**args, **changes})
        except ValueError as exc:
            print("rejected", name, exc)
        else:
            raise ValueError("accepted " + name)

    def flip(data, i):
        return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]

    for key, off in [("body", 0x5E), ("body", 0x32F), ("source_cfi", 1),
                     ("caller", 23), ("caller", 33), ("caller", 45)]:
        reject(f"{key}+{off}", **{key: flip(args[key], off)})
    reject("placed", body=args["node"])
    reject("truncated", body=args["body"][:-1])
    reject("missing RELA", fields=args["fields"][:-1])
    for i, (off, kind, va) in enumerate(FIELDS):
        other = FIELDS[2-i][2] if kind == 2 else 0x64E94F8
        node = args["node"]
        reject(f"swapped destination {off}", node=node[:off] +
               struct.pack("<i", other - START - off - 4) + node[off+4:])
        fields = args["fields"].copy()
        fields[i] = (off, kind, -4, LOCATIONS.get(other, "different panic"))
        reject(f"swapped referent {off}", fields=fields)
    reject("wrong panic FDE", slots={**SLOTS, GOT: START})
    reject("wrong Location", locations={**LOCATIONS, 0x646EBF0: LOCATIONS[0x646E170]})


def main():
    require(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT / "work").mkdir(exist_ok=True)
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("rustc 1.95.0 " in version and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    print(HERE.name, SHA, version, "pyelftools", elftools.__version__, "python", sys.version.split()[0])
    node, slots, locations, caller, node_cfi = target()
    first = build()
    require(first == build(), "rebuild disagreement")
    symbol, body, fields, source_cfi = first
    args = dict(body=body, fields=fields, source_cfi=source_cfi, node=node, slots=slots,
                locations=locations, caller=caller, node_cfi=node_cfi)
    count = compare(**args)
    controls(args)
    record = dict(component="risk", target_sha256=SHA, start=START, end=END,
                  target_body_sha256=sha(node), source_sha256=sha(body), symbol=symbol,
                  raw_equal=sum(x == y for x, y in zip(body, node)), non_relocation_equal=count,
                  differing_offsets=[i for i in range(len(node)) if body[i] != node[i]],
                  relocations=[dict(offset=o, width=4, kind=k, addend=a) for o,k,a,_ in fields],
                  bindings=[dict(target=va, object=field[3]) for field, (_, _, va) in zip(fields, FIELDS)],
                  relative={hex(k): hex(v) for k,v in slots.items()}, cfi=source_cfi.hex())
    print("object", body.hex(), "\ntarget", node.hex())
    result = json.dumps(record, indent=2, sort_keys=True) + "\n"
    print(result)
    for name, content in [("lookup.bin", body), ("records.json", result.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, "stale " + name)


if __name__ == "__main__":
    main()
