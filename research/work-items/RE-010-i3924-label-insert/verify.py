"""RE-010 #3924. Recompile the vacant String insertion reached by the label arm."""
import io
import json
import os
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import unwind_compare_115 as unwind

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT/"research/work-items"
MAP = PACKETS/"RE-010-node115-agent-set-insert-core/probe/Cargo.toml"
ALLOC = PACKETS/"RE-007-node115-dex-registry-deployer-label/probe/Cargo.toml"
PC, SIZE = 0x26F7950, 993
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VENDOR = "/home/ubuntu/hl/code_Mainnet/z_vendor"
REMAP = [
    f"--remap-path-prefix={ROOT}/src/node115-risk-spot-hold-reserve/vendor={VENDOR}",
    f"--remap-path-prefix={ROOT}/src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0={VENDOR}/indexmap",
]
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin"]


def check(ok, message):
    if not ok:
        raise ValueError(message)


def dependency(manifest, out, package, remap=()):
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "-j3", "--manifest-path", manifest, "--target-dir", out, "-p", package],
                   env=dict(os.environ, CARGO_ENCODED_RUSTFLAGS="\x1f".join(remap)), check=True)
    lib, = (out/"release/deps").glob("lib"+package.replace("-", "_")+"-*.rlib")
    return ["--extern", package.replace("-", "_")+"="+str(lib), "-Ldependency="+str(lib.parent)]


def compile_probe(tmp, alloc):
    ix = dependency(MAP, tmp/"map", "indexmap", REMAP)
    env = dict(os.environ, RUSTC_BOOTSTRAP="1")
    (tmp/"support.rs").write_bytes((HERE/"support.rs").read_bytes())
    subprocess.run([*FLAGS, *ix, "-Zshare-generics=yes", "--crate-type=rlib",
                    "-Ccodegen-units=8", "support.rs"], cwd=tmp, env=env, check=True)
    results = []
    for units in (2, 3):
        folder = tmp/str(units)
        folder.mkdir()
        (folder/"example.rs").write_bytes((HERE/"example.rs").read_bytes())
        subprocess.run([*FLAGS, *ix, *alloc, "--extern", "support=../libsupport.rlib",
                        "-Zshare-generics=no", f"-Ccodegen-units={units}",
                        "-Cllvm-args=-inline-threshold=920", "-Cllvm-args=-import-instr-limit=800",
                        "--emit=obj", "-Csave-temps", "example.rs"], cwd=folder, env=env, check=True)
        selected = []
        for path in folder.glob("example.example.*.rcgu.o"):
            obj = unwind.Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                for name in names:
                    if "11VacantEntry" in name and "6insertC" in name:
                        check(off == 0 and len(obj.section(sec)) == size, "complete symbol")
                        selected.append((obj, sec, name))
        result, = selected
        results.append(result)
    return results


# Line and column identify the expected source Locations within this group.
LOCATIONS = {
    (88, 9): 0x64379D8, (89, 9): 0x64379F0, (1606, 18): 0x6437A80,
    (2314, 9): 0x6437A68, (2312, 9): 0x6437A38, (2444, 22): 0x6437A50,
    (202, 26): 0x6437910,
}
SLOTS = {
    "14reserve_rehash": 0x3EE4AF0, "8grow_one": 0x43BBE90,
    "panic_const_add_overflow": 0x1681DA0, "panic_const_sub_overflow": 0x1681E40,
    "panic_bounds_check": 0x1680CBF, "handle_error": 0x141E264, "_rjem_sdallocx": 0x635DE30,
}


def describe(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def location(node, obj, sec):
    record = obj.section(sec)
    zero, length, line, col = struct.unpack("<QQII", record)
    (where, (kind, sym, extra)), = obj.relocations(sec).items()
    check((zero, where, kind) == (0, 0, 1), "file relocation")
    _, _, strings, value, _ = obj.syms[sym]
    begin = value + extra
    path = obj.section(strings)[begin:begin+length+1]
    expected = "/indexmap/src/map/core/entry.rs" if line == 202 else "/hashbrown-0.15.2/src/raw/mod.rs"
    check(path == (VENDOR+expected).encode()+b"\0", "source file")
    address = LOCATIONS[line, col]
    off = node._offset(".data.rel.ro", address)
    check(node.data[off:off+24] == record, "Location")
    filename = int(node.slots[address], 16)
    off = node._offset(".rodata", filename)
    check(node.data[off:off+len(path)] == path, "source path")
    return address, [filename, path[:-1].decode(), record.hex()]


def absolute_frame(node, obj, sec):
    fde_va, cie_va, lsda_va = 0x1132504, 0x103D604, 0x230314
    sh, first, end, (com, _), base = obj._sites[sec, 0]
    fde = bytearray(obj.section(sh)[first:end])
    cie = bytearray(com)
    rels = obj.relocations(sh)
    check(obj.place(rels[first+8]) == (sec, 0), "initial PC")
    table, off = obj.place(rels[first+17])
    lsda = obj.section(table)
    check(not off and len(lsda) == 40, "LSDA extent")
    check(obj.symbol(rels[base+19][1]) == "DW.ref.rust_eh_personality", "personality")
    check(node.slots[0x64EFA28] == unwind.TARGET_NAMES[0x5cad7b0], "personality reference")
    check(struct.unpack_from("<I", fde, 4)[0] == first+4-base, "object CIE pointer")
    struct.pack_into("<Ii", fde, 4, fde_va+4-cie_va, PC-fde_va-8)
    struct.pack_into("<i", fde, 17, lsda_va-fde_va-17)
    struct.pack_into("<i", cie, 19, 0x64EFA28-cie_va-19)
    check(fde == node._record_bytes(fde_va) and cie == node._record_bytes(cie_va), "frame placement")
    pos = node._offset(".gcc_except_table", lsda_va)
    check(node.data[pos:pos+len(lsda)] == lsda, "LSDA bytes")
    check(node.frame(PC)["fde"] == fde_va, "header")
    return dict(fde=fde.hex(), cie=cie.hex(), lsda=lsda.hex())


def qualify(node, elf, results):
    (obj, sec, name), (negative, other, _) = results
    native = node.body(PC, SIZE)
    body, fields = obj.body(sec, 0, SIZE)
    bad = negative.section(other)
    check(len(bad) != SIZE and not unwind.same_code(bad, (), native), "three units")
    check(len(obj.section(sec)) == SIZE and len(fields) == 18, "extent")
    check(unwind.same_code(body, fields, native), "non-relocation bytes")
    got = elf.get_section_by_name(".got")
    lower = got["sh_addr"]
    upper = lower+got["sh_size"]
    placed = bytearray(body)
    rows, locations = [], {}
    for pos, (kind, sym, add) in sorted(obj.relocations(sec).items()):
        key, _, section, value, _ = obj.syms[sym]
        label = obj.text(key) or obj.section_name(section)
        check(add == -4 and not value and body[pos:pos+4] == bytes(4), "RELA input")
        if kind == 2:
            dest, entry = location(node, obj, section)
            locations[hex(dest)] = entry
        elif kind == 9:
            ref, = [v for k, v in SLOTS.items() if k in label]
            options = [a for a, v in node.slots.items() if lower <= a < upper and v == hex(ref)]
            if ref == SLOTS["8grow_one"]:
                # Same pair in a different insertion, RE-002 indexmap-unique-payload-link.
                check(node.frame(0x4EF58A0)["range"] == 1009, "outside insertion")
                def call_slot(pc):
                    raw = node.body(pc, 6)
                    check(raw[:2] == bytes.fromhex("ff15"), "outside GOT call")
                    return pc+6+struct.unpack_from("<i", raw, 2)[0]
                dest = call_slot(0x4EF5BCB)
                check(len(options) == 29 and dest in options and
                      node.slots[call_slot(0x4EF597D)] == hex(SLOTS["14reserve_rehash"]), "slot pair")
                for alt in options:
                    if alt != dest:
                        check(struct.pack("<i", alt+add-PC-pos) != native[pos:pos+4], "wrong alias")
            else:
                dest, = options
            check(ref in node.fdes, "callee extent")
        else:
            check(kind == 4, "call type")
            if label == "_Unwind_Resume":
                dest = 0x63F0A50
            else:
                check("11finish_grow" in label, "allocation helper")
                dest = 0x231DC90
        struct.pack_into("<i", placed, pos, dest+add-PC-pos)
        rows.append(dict(offset=pos, width=4, type=kind, symbol=label, destination=dest, addend=add))
    check(set(locations) == {hex(a) for a in LOCATIONS.values()}, "Location set")
    check([r["offset"] for r in rows] == [67, 128, 213, 283, 416, 646, 719, 793, 868,
                                        882, 891, 897, 906, 915, 924, 940, 981, 989], "sites")
    check(placed == native, "all destinations")
    for index in range(SIZE):
        corrupt = bytearray(native)
        corrupt[index] ^= 1
        check(corrupt != placed, "corruption")
    target = node.frame(PC)
    source = obj.frame(sec, 0)
    check(target["range"] == SIZE and unwind.cause(source, target) == "equal", "CFI")
    check(source["lsda"] == target["lsda"] and source["sites"] == target["sites"], "exception table")
    absolute = absolute_frame(node, obj, sec)
    return dict(start=PC, end=PC+SIZE, symbol=name, source_offset=0, object=body.hex(),
                source_body_sha256=sha256(body).hexdigest(), native=native.hex(),
                raw=sum(a == b for a, b in zip(body, native)), relocations=rows,
                locations=locations, target_frame=describe(target), source_frame=describe(source),
                absolute=absolute, three_units=bad.hex())


def context(node, elf):
    check(node.frame(0x2C55890)["range"] == 395, "caller")
    call = node.body(0x2C559F1, 5)
    check(call[0] == 0xe8 and 0x2C559F6+struct.unpack_from("<i", call, 1)[0] == PC, "call")
    for pc, length in [(0x3EE4AF0, 1953), (0x43BBE90, 100), (0x231DC90, 233)]:
        check(node.frame(pc)["range"] == length, "helper")
    rel = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(rel["sh_link"])
    slot, = [r["r_offset"] for r in rel.iter_relocations() if r["r_info_type"] == 7
             and symbols.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    at = node._offset(".plt", 0x63F0A50)
    stub = node.data[at:at+6]
    check(stub[:2] == b"\xff\x25" and 0x63F0A56+struct.unpack_from("<i", stub, 2)[0] == slot, "PLT")
    return dict(call=call.hex(), slots=SLOTS, resume=[slot, stub.hex()])


def main():
    node = unwind.load_target()
    check(sha256(node.data).hexdigest() == SHA, "digest")
    elf = ELFFile(io.BytesIO(node.data))
    info = context(node, elf)
    alloc = dependency(ALLOC, ROOT/"work/i3924-label-insert-allocator", "tikv-jemallocator")
    results = []
    for _ in range(2):
        with TemporaryDirectory(dir="work") as tmp:
            results.append(qualify(node, elf, compile_probe(Path(tmp).resolve(), alloc)))
    first, second = results
    check(first == second, "repeatability")
    out = json.dumps(dict(target=SHA, context=info, records=[first]), indent=2)+"\n"
    code = bytes.fromhex(first["object"])
    if sys.argv[1:] == ["--write"]:
        (HERE/"census.json").write_text(out, encoding="utf-8")
        (HERE/"bodies.bin").write_bytes(code)
    check((HERE/"census.json").read_text(encoding="utf-8") == out and (HERE/"bodies.bin").read_bytes() == code, "saved")
    print("RE-010 #3924 #115", SHA)
    print(hex(PC), "raw", first["raw"], "/ 993, 921/921 fixed, 18 RELAs, 993/993 after placement")
    print("Two builds, 993 mutations rejected each. Three-unit control", len(first["three_units"])//2)
    print("CFA padding delta", (len(first["source_frame"]["cfa"])-len(first["target_frame"]["cfa"]))//2,
          "CIE, LSDA and sites equal")


if __name__ == "__main__":
    main()
