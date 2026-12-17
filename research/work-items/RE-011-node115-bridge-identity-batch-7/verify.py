"""Rebuild and place the tag 4 adapter, hash builder and validator set destructor. Neither ELF is executed."""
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
FUNCTIONS = {"adapter": (0x3676390, 0x3676427, 7), "digest": (0x3b5eaf0, 0x3b5efaf, 24),
             "drop": (0x36dc810, 0x36dc869, 3)}
LABEL = b"updateValidatorSet"
HELPERS = {"convert": 0x3675e90, "absorb": 0x5cda910, "finalize": 0x5cdad40,
           "_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30, "handle_error": 0x141e264}


def chunk(data, sec):
    return data[sec["offset"]:sec["offset"] + sec["size"]]


def cstring(table, offset):
    return table[offset:table.index(0, offset)].decode()


def bindings(image):
    """Use ELF metadata and data outside the blanked function only."""
    secs = {s["name"]: s for s in sections(image)}
    fdes = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    for start, end, _ in FUNCTIONS.values():
        require(fdes[start] == end, "FDE extent")
    require(fdes[0x4526230] == 0x4526e40 and fdes[0x44e8f00] == 0x44e9694, "adjacent bounds")
    call = 0x45263b1
    off = secs[".text"]["offset"] + call - secs[".text"]["address"]
    require(image[off] == 0xe8 and call + 5 + struct.unpack_from("<i", image, off + 1)[0]
            == FUNCTIONS["adapter"][0], "tag 4 entry")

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

    require(reference(".plt", 0x63f0a50, b"\xff\x25") == imports["_Unwind_Resume", 7], "PLT")
    result = {key: (9, got(entry)) for key, entry in HELPERS.items()}
    result.update(memcpy=(9, imports["memcpy", 6]), _Unwind_Resume=(4, 0x63f0a50),
                  encode=(4, 0x44e8f00), literal=(2, unique(LABEL)),
                  digest=(4, FUNCTIONS["digest"][0]), drop=(4, FUNCTIONS["drop"][0]))
    return result


def build(directory, destinations):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--manifest-path", str(HERE / "Cargo.toml"), "--target-dir", directory,
                    "--lib", "--", "-C", "save-temps", "-C", "llvm-args=-no-stack-coloring"], check=True, cwd=ROOT)
    found = {}
    for obj in (directory / "release/deps").glob("bridge_set_probe.bridge_set_probe.*.rcgu.o"):
        data = obj.read_bytes()
        secs = sections(data)
        for sec in secs:
            name = sec["name"]
            if not name.startswith(".text."):
                continue
            if name == ".text.update":
                key = "adapter"
            elif "bridge_set_probe6digest" in name:
                key = "digest"
            elif "drop_in_place" in name and "bridge_set_probe..Set$" in name:
                key = "drop"
            else:
                continue
            require(key not in found, "ambiguous symbol")
            found[key] = extract(data, secs, name, destinations)
    require(set(found) == set(FUNCTIONS), "missing symbol")
    return found


def extract(data, secs, name, destinations):
    tables = {s["name"]: chunk(data, s) for s in secs}
    body = tables[name]
    symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
    index, = [i for i, sec in enumerate(secs) if sec["name"] == name]
    require(any(idx == index and info & 15 == 2 and pos == 0 and size == len(body)
                for _, info, _, idx, pos, size in symbols), "incomplete compiler symbol")
    rows = []
    for off, info, add in struct.iter_unpack("<QQq", tables[".rela" + name]):
        n, _, _, idx, pos, size = symbols[info >> 32]
        symbol = cstring(tables[".strtab"], n) if n else secs[idx]["name"]
        if symbol.startswith(".rodata..Lanon."):
            require(chunk(data, secs[idx]) == LABEL, "wrong ABI label")
            key = "literal"
        elif "bridge_set_probe6encode" in symbol:
            key = "encode"
        elif "bridge_set_probe6digest" in symbol:
            key = "digest"
        elif "drop_in_place" in symbol and "bridge_set_probe..Set$" in symbol:
            key = "drop"
        elif symbol.endswith("handle_error"):
            key = "handle_error"
        else:
            key = symbol
        kind, dest = destinations[key]
        require(info & 0xffffffff == kind and add == -4, "relocation kind or addend")
        rows.append(dict(offset=off, type=kind, width=4, addend=add,
                         binding=key, destination=hex(dest)))
    return body, rows


def place(body, rows, start):
    out = bytearray(body)
    for row in rows:
        off = row["offset"]
        require(out[off:off + 4] == bytes(4), "nonempty RELA field")
        value = int(row["destination"], 16) + row["addend"] - start - off
        struct.pack_into("<i", out, off, value)
    return bytes(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact hash")
    text, = [s for s in sections(image) if s["name"] == ".text"]
    bias = text["offset"] - text["address"]
    blank = bytearray(image)
    for start, end, _ in FUNCTIONS.values():
        blank[bias + start:bias + end] = bytes(end - start)
    destinations = bindings(blank)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        compiled = build(Path(tmp), destinations)
    report = dict(sha256=SHA, bindings=destinations, functions={},
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    files = {}
    for key, (start, end, count) in FUNCTIONS.items():
        body, rows = compiled[key]
        target = image[bias + start:bias + end]
        require(len(rows) == count and len(body) == end - start, "extent or RELA count")
        raw = compare(body, target, rows)
        placed = place(body, rows, start)
        final = compare(placed, target, [])
        require(raw["relocation_qualified"] and final["raw_equal"], f"{key} mismatch")
        for i, row in enumerate(rows):
            shifted = rows.copy()
            shifted[i] = dict(row, addend=row["addend"] + 1)
            require(place(body, shifted, start) != target, "shift undetected")
        mutations = [0, 4, 12] if key != "digest" else [0, 0x15, 0x1af, 0x1d0, 0x2ee]
        for offset in mutations:
            bad = bytearray(body)
            bad[offset] ^= 1
            require(not compare(bad, target, rows)["relocation_qualified"], "mutation accepted")
        report["functions"][key] = dict(start=start, end=end, source_sha256=digest(body),
            placed_sha256=digest(placed), relocations=rows, object_comparison=raw,
            comparison=final, shifts_rejected=count, mutations_rejected=mutations)
        files.update({key + ".o.bin": body, key + ".placed.bin": placed})
    files["records.json"] = (json.dumps(report, indent=2) + "\n").encode()
    for name, value in files.items():
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, name + " drift")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
