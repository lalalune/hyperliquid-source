"""Rebuild and place the bridge agent caller. Neither ELF is executed."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x4526e40, 0x45270f8
FORMAT = b"\x07Bridge2\xc0\0"
# Helper entry VAs from the static selector and preimage analyses.
HELPERS = {
    "inner": 0x4526230, "ChainDisplay": 0x1778c60, "format_inner": 0x141e3a0,
    "intern": 0x1546aa0, "_rjem_sdallocx": 0x635de30, "lookup": 0x154ad50,
    "update": 0x5cda910, "finalize": 0x5cdad40, "_rjem_malloc": 0x6355830,
    "unwrap_failed": 0x1680c10, "handle_error": 0x141e264,
}


def chunk(data, sec):
    return data[sec["offset"]:sec["offset"] + sec["size"]]


def cstring(table, offset):
    return table[offset:table.index(0, offset)].decode()


def bindings(image):
    """Use ELF metadata and data outside the blanked function only."""
    secs = {s["name"]: s for s in sections(image)}
    fdes = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    require(fdes[START] == END, "agent extent")
    require(fdes[0x4302cd0] == 0x4302e41, "pair encoder extent")
    require(fdes[0x4526230] == START, "dispatcher extent")

    def read(name, va, length):
        s = secs[name]
        off = va - s["address"]
        require(0 <= off <= s["size"] - length, name)
        pos = off + s["offset"]
        return image[pos:pos + length]

    def unique(literal):
        pool = chunk(image, secs[".rodata"])
        require(pool.count(literal) == 1, "ambiguous data")
        return secs[".rodata"]["address"] + pool.index(literal)

    def reference(section, va, prefix):
        insn = read(section, va, 6)
        require(insn[:2] == prefix, "indirect branch")
        return va + 6 + struct.unpack_from("<i", insn, 2)[0]

    symbols = chunk(image, secs[".dynsym"])
    names = chunk(image, secs[".dynstr"])
    relative, imports = {}, {}
    for table in (".rela.dyn", ".rela.plt"):
        for va, info, add in struct.iter_unpack("<QQq", chunk(image, secs[table])):
            if info == 8:
                relative[va] = add
            elif info & 0xffffffff in (6, 7):
                name, = struct.unpack_from("<I", symbols, (info >> 32) * 24)
                imports[cstring(names, name), info & 0xffffffff] = va

    def got(entry):
        start = secs[".got"]["address"]
        slot, = [va for va, dest in relative.items() if dest == entry
                 and start <= va < start + secs[".got"]["size"]]
        return slot

    for caller in (0x44d6cd8, 0x44d72ed):
        require(reference(".text", caller, b"\xff\x15") == got(START), "caller")
    path = unique(b"l1/src/bridge_request.rs")
    location, = [va for va, dest in relative.items() if dest == path and
                 read(".data.rel.ro", va + 8, 16) == struct.pack("<QII", 24, 83, 78)]
    require(reference(".plt", 0x63f0a50, b"\xff\x25") == imports["_Unwind_Resume", 7], "PLT")
    result = {key: (9, got(entry)) for key, entry in HELPERS.items()}
    result.update(memcpy=(9, imports["memcpy", 6]), _Unwind_Resume=(4, 0x63f0a50),
                  encode=(4, 0x4302cd0), template=(2, unique(FORMAT)), location=(2, location))
    return result


def build(directory, destinations):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--manifest-path", str(HERE / "Cargo.toml"), "--target-dir", directory,
                    "--lib", "--", "-C", "save-temps"], check=True, cwd=ROOT)
    obj, = (directory / "release/deps").glob("agent_probe.agent_probe.*.rcgu.o")
    data = obj.read_bytes()
    secs = sections(data)
    tables = {s["name"]: chunk(data, s) for s in secs}
    name, = [s for s in tables if s.startswith(".text.") and "AgentRequest11build_agent" in s]
    body = tables[name]
    symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
    index, = [i for i, sec in enumerate(secs) if sec["name"] == name]
    require(any(idx == index and info & 15 == 2 and pos == 0 and size == len(body)
                for _, info, _, idx, pos, size in symbols), "incomplete compiler symbol")
    rows = []
    for off, info, add in struct.iter_unpack("<QQq", tables[".rela" + name]):
        n, _, _, idx, pos, size = symbols[info >> 32]
        symbol = cstring(tables[".strtab"], n) if n else secs[idx]["name"]
        if symbol.startswith(".Lanon."):
            require(chunk(data, secs[idx])[pos:pos + size] == FORMAT, "format template")
            key = "template"
        elif symbol.startswith(".data.rel.ro..Lanon."):
            key = "location"
        elif symbol.startswith(".text._ZN11agent_probe6encode"):
            key = "encode"
        elif symbol in destinations:
            key = symbol
        else:
            key, = [k for k in ("ChainDisplay", "format_inner", "unwrap_failed", "handle_error")
                    if k in symbol]
        kind, dest = destinations[key]
        require(info & 0xffffffff == kind and add == -4, "relocation kind or addend")
        rows.append(dict(offset=off, type=kind, width=4, addend=add,
                         binding=key, destination=hex(dest)))
    require(len(rows) == 18 and {r["binding"] for r in rows} == set(destinations), "bindings")
    return body, rows


def place(body, rows):
    out = bytearray(body)
    for row in rows:
        off = row["offset"]
        require(out[off:off + 4] == bytes(4), "nonempty RELA field")
        value = int(row["destination"], 16) + row["addend"] - START - off
        struct.pack_into("<i", out, off, value)
    return bytes(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = bytearray((ROOT / "artifacts/node/115/hl-node").read_bytes())
    require(digest(image) == SHA, "wrong target")
    text, = [s for s in sections(image) if s["name"] == ".text"]
    off = START - text["address"] + text["offset"]
    target = bytes(image[off:off + END - START])
    image[off:off + len(target)] = bytes(len(target))
    destinations = bindings(image)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, rows = build(Path(tmp), destinations)
    raw = compare(body, target, rows)
    require(raw["relocation_qualified"], "compiler mismatch")
    linked = place(body, rows)
    final = compare(linked, target, [])
    require(final["raw_equal"], "placement mismatch")
    restored = bytearray(linked)
    for i, row in enumerate(rows):
        shifted = rows.copy()
        shifted[i] = dict(row, addend=row["addend"] + 8)
        require(place(body, shifted) != target, "shift undetected")
        restored[row["offset"]:row["offset"] + 4] = bytes(4)
    require(restored == body, "placement changed code")
    require(not compare(body, target, rows[1:])["relocation_qualified"], "missing mask")
    mutations = [0x9d, 0xb6, 0x172, 0x211, 0x213, 0x218]
    for pos in mutations:
        bad = bytearray(body)
        bad[pos] ^= 1
        require(not compare(bad, target, rows)["relocation_qualified"], "missed change")
    report = dict(target_sha256=SHA, start=START, end=END,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  helper_entries={k: hex(v) for k, v in HELPERS.items()},
                  target_body_sha256=digest(target), object_body_sha256=digest(body),
                  placed_sha256=digest(linked), relocations=rows, object_comparison=raw,
                  comparison=final, shifts_rejected=len(rows), missing_mask_rejected=True,
                  instruction_mutations_rejected=mutations)
    for name, value in [("body.bin", body), ("placed.bin", linked),
                        ("records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, name + " drift")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
