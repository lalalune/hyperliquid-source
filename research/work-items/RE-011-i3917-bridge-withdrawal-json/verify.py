"""RE-011 #3917. Compare unlinked withdrawal and deposit JSON code with node 115. Static only."""
import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, load_registry, require
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WITHDRAWAL, DEPOSIT = 0x44D5F70, 0x44D3D10
PATH = b"serde_json/src/ser.rs"
LITERALS = {
    222: (0x7D16C8, b"usd"),
    584: (0x7DB8E6, b"internal error: entered unreachable code"),
}
LOCATIONS = {591: (0x6493AD0, 664, 42), 684: (0x648CFF8, 2022, 9), 697: (0x648CFE0, 2032, 9)}
CALLS = {
    100: (0x4713BA0, "12SerializeMap13serialize_keyeE"),
    201: (0x3EE7590, "15withdrawal_json3hexQ"),
    238: (0x4648C20, "12SerializeMap15serialize_entryeyE"),
    **{i: (0x43BD910, "7reserve21do_reserve_and_handle") for i in [445, 529, 565, 629, 668]},
}
GOT = {373: (0x64DF508, "memcpy", None), 602: (0x64DF730, "9panicking5panic", 0x1680E60),
       690: (0x64DF520, "panic_const_add_overflow", 0x1681DA0),
       703: (0x64DF848, "panic_const_sub_overflow", 0x1681E40)}
WITHDRAWAL_EDGES = [
    (0x44D27A0, 0x44D2924, 0x44F4A00), (0x44F4A00, 0x44F4A5A, 0x3684520),
    (0x3684520, 0x36845DF, 0x4648AC0), (0x4648AC0, 0x4648BC8, 0x4626710),
    (0x4626710, 0x4626ADD, 0x3681D00), (0x3681D00, 0x3681DAA, 0x3677450),
    (0x3677450, 0x36775F6, WITHDRAWAL), (0x3681D00, 0x3681DD5, 0x465B330),
    (0x465B330, 0x465B444, 0x4623370), (0x4623370, 0x462367D, WITHDRAWAL),
]
DEPOSIT_EDGES = [
    (0x44D27A0, 0x44D2844, 0x3684BD0), (0x3684BD0, 0x3684CCA, 0x464C900),
    (0x464C900, 0x464CA1D, 0x463D4C0), (0x463D4C0, 0x463D88D, 0x3682540),
    (0x3682540, 0x36825EA, 0x3677060), (0x3677060, 0x3677206, DEPOSIT),
    (0x3682540, 0x3682615, 0x465C3F0), (0x465C3F0, 0x465C504, 0x4611250),
    (0x4611250, 0x461155D, DEPOSIT),
]
FIRST_KEY = {WITHDRAWAL: (0x7D057D, b"destination"), DEPOSIT: (0x459FA4, b"user")}
BOUNDS = {WITHDRAWAL: 0x44D6233, DEPOSIT: 0x44D3FD3}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def relas(elf, section):
    rel = elf.get_section_by_name(".rela" + section.name)
    symbols = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        yield r["r_offset"], r["r_info_type"], r["r_addend"], symbols.get_symbol(r["r_info_sym"])


def extract(objects, va):
    literals = {**LITERALS, 87: FIRST_KEY[va]}
    vote = "14WithdrawalVote" if va == WITHDRAWAL else "11DepositVote"
    # ThinLTO can import a Location while leaving the definition in another object.
    definitions = {}
    for elf in objects:
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name and isinstance(sym["st_shndx"], int) and sym["st_info"]["bind"] == "STB_GLOBAL":
                require(sym.name not in definitions, "multiple definitions")
                definitions[sym.name] = (elf, sym)

    def data(elf, sym):
        if sym["st_shndx"] == "SHN_UNDEF":
            elf, sym = definitions[sym.name]
        require(sym["st_value"] == 0, "symbol offset")
        return elf, elf.get_section(sym["st_shndx"])

    (elf, section), = [(e, s) for e in objects for s in e.iter_sections()
                       if s.name.startswith(".text._R") and vote in s.name
                       and "9Serialize9serializeQ" in s.name and "15PrettyFormatter" in s.name]
    body = section.data()
    fields = []
    for off, kind, add, sym in relas(elf, section):
        require(sym["st_value"] == 0 and add == -4, "symbol or addend")
        if off in CALLS or off in GOT:
            dest, role = (CALLS if off in CALLS else GOT)[off][:2]
            require(kind == (4 if off in CALLS else 9) and role in sym.name, "wrong call")
            if off in (100, 201, 238):
                require("15PrettyFormatter" in sym.name and "3vec3VechE" in sym.name, "formatter")
        else:
            require(kind == 2, "PC-relative data")
            owner, s = data(elf, sym)
            if off in literals:
                dest, literal = literals[off]
                require(s.name.startswith(".rodata") and s.data() == literal, "different literal")
                role = literal.decode()
            else:
                dest, line, col = LOCATIONS[off]
                require(s.name.startswith(".data.rel.ro") and
                        s.data() == struct.pack("<QQII", 0, len(PATH), line, col), "Location")
                (pos, k, shift, file), = relas(owner, s)
                _, path = data(owner, file)
                require((pos, k) == (0, 1) and shift >= 0 and path.name.startswith(".rodata")
                        and path.data()[shift:shift+len(PATH)] == PATH, "Location path")
                role = f"{PATH.decode()}:{line}:{col}"
        fields.append(dict(offset=off, width=4, type=kind, addend=add,
                           symbol=role, destination=hex(dest)))
    return body, fields


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        stage = Path(tmp)
        for name in ("Cargo.lock", "lib.rs", "main.rs"):
            shutil.copyfile(HERE / name, stage / name)
        vendor = stage / "serde_json"
        shutil.copytree(ROOT / "src/global-constants/vendor/serde_json-1.0.152", vendor)
        ser = vendor / "src/ser.rs"
        key = "#[inline]\n    fn serialize_key<T>"
        source = ser.read_text()
        require(source.count(key) == 1, "key annotation")
        ser.write_text(source.replace(key, key.replace("inline", "inline(never)")))
        manifest = (HERE / "Cargo.toml").read_text().replace(
            "../../../src/global-constants/vendor/serde_json-1.0.152", "serde_json")
        (stage / "Cargo.toml").write_text(manifest.replace("../../../src/", str(ROOT / "src") + "/"))
        flags = f"-C symbol-mangling-version=v0 --remap-path-prefix={vendor}=serde_json"
        cmd = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
               "--bin", "votebin", "--", "-Csave-temps"]
        print(" ".join(cmd), flush=True)
        subprocess.run(cmd, check=True, cwd=stage, env=dict(os.environ, RUSTFLAGS=flags,
                       CARGO_TARGET_DIR=str(stage / "target")))
        objects = [ELFFile(BytesIO(p.read_bytes())) for p in
                        stage.glob("target/release/deps/votebin-*.votebin.*rcgu.o")]
        return {va: extract(objects, va) for va in BOUNDS}


def validate(va, body, fields, target):
    require(len(body) == len(target) == BOUNDS[va] - va, "FDE size")
    expected = {87: FIRST_KEY[va], **LITERALS, **LOCATIONS, **CALLS, **GOT}
    require([r["offset"] for r in fields] == sorted(expected), "RELA offsets")
    instructions = {pc+n: (n, op) for pc,n,op,_ in MD.disasm_lite(body, va)}
    for row in fields:
        i = row["offset"]
        size, op = ((5, "call") if i in CALLS else (6, "call") if i in GOT and i != 373
                    else (7, "mov") if i == 373 else (7, "lea"))
        require(instructions.get(va+i+4) == (size, op), "instruction")
        require(body[i:i+4] == bytes(4) and row["addend"] == -4, "placed or shifted")
        dest = va+i+4+struct.unpack_from("<i", target, i)[0]
        require(dest == expected[i][0] == int(row["destination"], 16), "redirect")
    result = compare(body, target, fields)
    require(result["relocation_qualified"], "ordinary byte mismatch")
    return result


def edge(code, start, pc, dest):
    decoded = {a: (n, op, arg) for a,n,op,arg in MD.disasm_lite(code, start)}
    require(decoded.get(pc) == (5, "call", hex(dest)), f"caller {pc:#x}")


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("corruption accepted")


def audit(raw, wins, bounds, va):
    elf = ELFFile(BytesIO(raw))
    require(bounds[va] == BOUNDS[va], "vote FDE")

    def read(name, va, length):
        s = elf.get_section_by_name(name)
        off = va - s["sh_addr"]
        require(0 <= off <= s.data_size - length, name)
        p = off + s["sh_offset"]
        return raw[p:p+length]

    def code(addr):
        return read(".text", addr, bounds[addr]-addr)

    dyn = {a: (info, add) for a,info,add in
           struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    for slot, name, addr in GOT.values():
        read(".got", slot, 8)
        info, add = dyn[slot]
        if addr is None:
            require((info & 0xffffffff, add) == (6, 0) and
                    elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name == name, "memcpy")
        else:
            require((info, add) == (8, addr), "panic GOT")
    for addr, line, col in LOCATIONS.values():
        n, l, c = struct.unpack("<QII", read(".data.rel.ro", addr+8, 16))
        require(dyn[addr] == (8, 0x449AD3) and (line, col) == (l, c) and
                read(".rodata", 0x449AD3, n).endswith(b"/" + PATH), "target Location")
    for addr, literal in [*LITERALS.values(), FIRST_KEY[va]]:
        require(read(".rodata", addr, len(literal)) == literal, "target literal")
    deps = {a for a,_ in CALLS.values()} | {a for _,_,a in GOT.values() if a}
    for addr in sorted(deps):
        dep = ("rust-core" if addr < 0x3000000 else "rust-alloc" if addr == 0x43BD910
               else "vendored-crates")
        w, = [w for w in wins if w["start"] == addr]
        require(w.get("dependency") == dep and w["end"] == bounds[addr] and
                w["target_body_sha256"] == digest(code(addr)), f"dependency {addr:#x}")
        print(hex(addr), hex(bounds[addr]), dep, w["id"])

    edges = {}
    for start, pc, dest in (WITHDRAWAL_EDGES if va == WITHDRAWAL else DEPOSIT_EDGES):
        caller = code(start)
        edge(caller, start, pc, dest)
        i = pc-start
        edges[hex(pc)] = dict(caller=hex(start), data=caller[i:i+5].hex(), target=hex(dest))
        changed = bytearray(caller)
        struct.pack_into("<i", changed, i+1, 0x44D6240-pc-5)
        reject(edge, changed, start, pc, dest)
    if va == WITHDRAWAL:
        lea, mov, addr, key = 0x44F4A14, 0x44F4A1B, 0x7D0A13, b"withdrawal_signatures"
    else:
        lea, mov, addr, key = 0x44D27F1, 0x44D27FB, 0x7D09DD, b"eth_id_to_deposit_votes"
    insn = read(".text", lea, 7)
    require(insn[:3] == b"\x48\x8d\x35" and lea+7 + struct.unpack_from("<i", insn, 3)[0]
            == addr and read(".text", mov, 5) == b"\xba" + struct.pack("<I", len(key)) and
            read(".rodata", addr, len(key)) == key, "Bridge2 key")
    return code(va), edges


def main(write):
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "artifact digest")
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(compiler.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, compiler, "Capstone", capstone.__version__)
    wins = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    bounds = {f["start"]: f["end"] for f in fde_extents(raw)[1] if f["section"] == ".text"}
    (ROOT / "work").mkdir(exist_ok=True)
    objects = build()
    require(objects == build(), "two clean builds differ")
    for va, end in BOUNDS.items():
        target, edges = audit(raw, wins, bounds, va)
        body, fields = objects[va]
        other = DEPOSIT if va == WITHDRAWAL else WITHDRAWAL
        reject(validate, va, objects[other][0], fields, target)
        swapped = bytearray(target)
        struct.pack_into("<i", swapped, 87, FIRST_KEY[other][0]-va-91)
        reject(validate, va, body, fields, swapped)
        check(write, va, end, wins, target, edges, body, fields, compiler)


def check(write, va, end, wins, target, edges, body, fields, compiler):
    kind = "withdrawal" if va == WITHDRAWAL else "deposit"
    field = "withdrawal_signatures" if va == WITHDRAWAL else "eth_id_to_deposit_votes"
    prefix = "" if va == WITHDRAWAL else "deposit-"
    overlaps = [w for w in wins if w["start"] < end and va < w["end"]]
    print(f"{va:#x}..{end:#x} overlaps:", len(overlaps))
    result = validate(va, body, fields, target)
    for i in range(len(body)):
        changed = bytearray(body)
        changed[i] ^= 1
        reject(validate, va, changed, fields, target)
    for j, r in enumerate(fields):
        i = r["offset"]
        alt = next(q for q in fields if q["type"] == r["type"] and q["destination"] != r["destination"])
        changed = bytearray(target)
        struct.pack_into("<i", changed, i, int(alt["destination"], 16)-va-i-4)
        reject(validate, va, body, fields, changed)
        reject(validate, va, body, fields[:j]+fields[j+1:], target)
        reject(validate, va, body, fields[:j]+[dict(r, addend=-3)]+fields[j+1:], target)
    print("Two clean builds agree. Rejected 707 source flips, 18 redirects, 18 omissions,",
          f"18 shifted addends, {len(edges)} caller redirects, other body and swapped key.")
    print(result)
    record = dict(sha256=SHA, rustc=compiler, start=hex(va), end=hex(end),
                  object_sha256=digest(body), target_sha256=digest(target), comparison=result,
                  relocations=fields, calls=edges)
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/" + prefix + "records.json"
    row = dict(id=f"node115-i3917-bridge-{kind}-json-{va:x}",
               label=f"Bridge2 {kind} vote PrettyFormatter JSON serializer ({va:#x})",
               component="bridge", target="node115", start=va, end=end,
               target_body_sha256=digest(target), source=dict(path=path+"/"+prefix+"vote.o.bin", encoding="binary",
               offset=0, length=len(body), body_sha256=digest(body)),
               source_kind="Independent Rust 1.95.0 Serde derive, unlinked post-ThinLTO object",
               boundary_basis=f"Complete #115 FDE, two {field} paths and 18 RELA bindings",
               evidence=evidence, relocations=dict(path=evidence, pointer=["relocations"]))
    require(overlaps == [row] or (write and not overlaps), "overlap or registry mismatch")
    if write and not overlaps:
        (ROOT / f"work/{kind}-json.row").write_text(json.dumps(row, sort_keys=True))
    for name, data in {"vote.o.bin": body, "records.json": (json.dumps(record, indent=2, sort_keys=True)+"\n").encode()}.items():
        if write:
            (HERE / (prefix+name)).write_bytes(data)
        else:
            require((HERE / (prefix+name)).read_bytes() == data, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
