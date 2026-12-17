"""Node #115 ABI token cleanup reached by the bridge agent pair encoder."""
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
OUTER, TOKEN, VECTOR = 0x42328a0, 0x3d8fae0, 0x4233c10


def build(path):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--manifest-path", str(HERE / "Cargo.toml"), "--target-dir", path,
                    "--lib", "--", "-C", "save-temps"], check=True, cwd=ROOT)
    obj, = (path / "release/deps").glob("bridge_drop_probe.bridge_drop_probe.*.rcgu.o")
    data = obj.read_bytes()
    secs = sections(data)
    tables = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in secs}
    symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
    names = tables[".strtab"]

    def relocations(section):
        for off, info, add in struct.iter_unpack("<QQq", tables[".rela" + section]):
            pos, _, _, idx, _, _ = symbols[info >> 32]
            name = names[pos:names.index(0, pos)].decode() if pos else secs[idx]["name"]
            yield off, info & 0xffffffff, add, name

    result = {}
    for va, selector in [(OUTER, "..Outer$"), (TOKEN, "..Token$"), (VECTOR, "vec..Vec$")]:
        text, = [name for name in tables if name.startswith(".text.") and selector in name
                 and (va == VECTOR or "vec..Vec$" not in name)]
        idx, = [i for i, sec in enumerate(secs) if sec["name"] == text]
        body = tables[text]
        require(any(info & 15 == 2 and sec == idx and start == 0 and length == len(body)
                    for _, info, _, sec, start, length in symbols), "symbol extent")
        table = text.replace(".text.", ".rodata.")
        jumps = []
        if va != VECTOR:
            require(tables[table] == bytes(36), "switch size")
            for off, kind, add, name in relocations(table):
                require(kind == 2 and name == text and off == 4 * len(jumps), "switch fixup")
                jumps.append(add - off)
            require(len(jumps) == 9, "switch count")
        rows = []
        for off, kind, add, name in relocations(text):
            if name == table:
                role, expected = "table", 2
            elif name.startswith(".text.") and "..Token$" in name:
                role, expected = "token", 4
            elif name == "_rjem_sdallocx":
                role, expected = "release", 9
            elif name.endswith("panic_in_cleanup"):
                role, expected = "cleanup", 9
            else:
                require(name == "_Unwind_Resume", "unknown symbol")
                role, expected = "unwind", 4
            require(kind == expected and add == -4, "unexpected fixup")
            rows.append(dict(type=kind, offset=off, binding=role, addend=add, width=4))
        result[va] = body, rows, jumps
    return result


def locate(pool, base, va, offsets):
    # For PC32 dispatch, table VA + signed entry = function VA + block offset.
    hits = []
    for pos in range(0, len(pool) - 36 + 1, 4):
        if struct.unpack_from("<i", pool, pos)[0] + base + pos != va + offsets[0]:
            continue
        if all(base + pos + x == va + off for x, off in
               zip(struct.unpack_from("<9i", pool, pos), offsets, strict=True)):
            hits.append(base + pos)
    address, = hits
    return address


def place(body, rows, va, bindings):
    output = bytearray(body)
    for row in rows:
        off = row["offset"]
        require(output[off:off + 4] == bytes(4), "unexpected RELA contents")
        value = bindings[row["binding"]] + row["addend"] - (va + off)
        struct.pack_into("<i", output, off, value)
    return bytes(output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "wrong target")
    secs = {s["name"]: s for s in sections(image)}
    fdes = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}

    def section(key):
        sec = secs[key]
        return image[sec["offset"]:sec["offset"] + sec["size"]]

    text = section(".text")
    base = secs[".text"]["address"]

    def call(va):
        off = va - base
        require(text[off] == 0xe8, "call opcode")
        return va + 5 + struct.unpack_from("<i", text, off + 1)[0]

    require(fdes[0x4302cd0] == 0x4302e41 and call(0x4526f31) == 0x4302cd0, "agent edge")
    callers = {0x4302d9e: TOKEN, 0x4302dec: VECTOR, 0x4302e01: OUTER, 0x4302e1e: TOKEN}
    require(all(call(k) == v for k, v in callers.items()), "pair cleanup")
    require(call(0x4233c3d) == call(0x4233c9d) == TOKEN, "vector cleanup")
    slots = {va: val for va, kind, val in struct.iter_unpack("<QQq", section(".rela.dyn"))
             if kind == 8}
    require(slots[0x64df4a0] == 0x635de30 and slots[0x64df4c0] == 0x1680cab, "GOT")
    common = dict(token=TOKEN, release=0x64df4a0, cleanup=0x64df4c0, unwind=call(0x4302e36))
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        compiled = build(Path(tmp))
    report = dict(sha256=SHA,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  calls={hex(k): hex(v) for k, v in callers.items()}, windows=[])
    files = {}
    for va, (body, rows, jumps) in compiled.items():
        end = fdes[va]
        target = text[va - base:end - base]
        raw = compare(body, target, rows)
        require(raw["relocation_qualified"], "object mismatch")
        bindings = common.copy()
        if jumps:
            pool = section(".rodata")
            pool_va = secs[".rodata"]["address"]
            bindings["table"] = locate(pool, pool_va, va, jumps)
            pos = bindings["table"] - pool_va
            encoded = struct.pack("<9i", *(va + x - bindings["table"] for x in jumps))
            require(encoded == pool[pos:pos + 36], "switch bytes")
            for i in range(9):
                bad = bytearray(encoded)
                bad[i * 4] ^= 1
                try:
                    locate(bad, bindings["table"], va, jumps)
                except ValueError:
                    continue
                raise ValueError("missed switch mutation")
        placed = place(body, rows, va, bindings)
        final = compare(placed, target, [])
        require(final["raw_equal"], "placement")
        for i, row in enumerate(rows):
            shifted = rows.copy()
            shifted[i] = dict(row, addend=row["addend"] + 8)
            require(place(body, shifted, va, bindings) != target, "shift undetected")
        bad = bytearray(body)
        bad[0] ^= 1
        require(not compare(bad, target, rows)["relocation_qualified"], "code mutation")
        report["windows"].append(dict(start=va, end=end, source_sha256=digest(body),
            placed_sha256=digest(placed), relocations=rows, jump_offsets=jumps,
            bindings={k: hex(v) for k, v in bindings.items()}, object_comparison=raw,
            comparison=final, shifts_rejected=len(rows), switch_mutations_rejected=len(jumps)))
        if va == OUTER:
            files.update({"body.bin": body, "placed.bin": placed})
    outer, token, vector = report["windows"]
    require(outer["jump_offsets"] == token["jump_offsets"], "dispatch mismatch")
    require(sum(r["binding"] == "token" for r in outer["relocations"]) == 6, "child calls")
    wrong = compare(compiled[TOKEN][0], files["placed.bin"], compiled[TOKEN][1])
    require(not wrong["relocation_qualified"], "recursive substitution")
    report["recursive_substitution"] = wrong
    files["records.json"] = (json.dumps(report, indent=2) + "\n").encode()
    for name, value in files.items():
        if args.write:
            (HERE / name).write_bytes(value)
        require((HERE / name).read_bytes() == value, name + " drift")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
