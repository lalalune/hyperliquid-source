"""RE-001 #3906. Rebuild and compare the node_ip_updater drop. Based on foundation-launch-drops (MIT)."""
from hashlib import sha256
from io import BytesIO
import json
import os
import tempfile
from pathlib import Path
import struct
import subprocess
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records
from vaults_registry_i3925 import load, upsert_windows

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/byte-windows/fp-foundation.json"
CASES = [
    ("ip", 0x5a7e360, 0x64b8fa0, 0x5a3be70, 0x5a3c2a3, 0x5a7e540, 320, b"node_ip_updater"),
]
BINDINGS = {
    "slow_a": (0x64dfdb8, 0x5ce86d0), "slow_b": (0x64dfdc8, 0x5ce8da0),
    "slow_capture": (0x64e72c0, 0x5a8c530), "slow_second": (0x64e6f20, 0x5a8ca60),
    "panic_in_cleanup": (0x64df4c0, 0x1680cab), "_Unwind_Resume": (0x63f0a50, None),
    "ip_drop..Entry$": (0x5a52490, None), "_rjem_sdallocx": (0x64df4a0, 0x635de30),
    "dying_next17h9603254fb6814f5b": (0x51dc470, None),
    "dying_next17h082e722bc57b2e75": (0x51ded00, None),
    "dying_next17h94b4f955a0c1c994": (0x51df460, None),
    "BTreeMap$LT$K$C$V$C$A$GT$$u20$as": (0x5242510, None),
    "ptr81drop_in_place$LT$ip_drop..l1_map": (0x5a3ed30, None),
    "ptr102drop_in_place$LT$ip_drop..l1_map": (0x5a3dbd0, None),
}
TRIPLE = "x86_64-unknown-linux-gnu"


def digest(data):
    return sha256(data).hexdigest()


def compile_probe():
    manifest = HERE.parent / "RE-001-node115-foundation-spawn-wrapper-w2/crate/Cargo.toml"
    target = Path("work/ip-deps")
    cargo = ["cargo", "+1.95.0", "build", "-j4", "--offline", "--locked", "--release",
             "--manifest-path", str(manifest), "-p", "tikv-jemallocator", "--target", TRIPLE,
             "--target-dir", str(target)]
    print("RUSTFLAGS='-C relocation-model=pie'", *cargo, flush=True)
    subprocess.run(cargo, check=True, env=dict(os.environ, RUSTFLAGS="-C relocation-model=pie"))
    deps = target / TRIPLE / "release/deps"
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    flags = ["rustc", "+1.95.0", "--edition", "2024", "--target", TRIPLE, "-O",
             "-C", "overflow-checks=yes", "-C", "relocation-model=pie", "--crate-type", "lib",
             "--emit", "obj", "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={lib}",
             str(HERE / "ip_drop.rs"), "-C", "codegen-units=16"]
    print(subprocess.check_output(flags[:2] + ["-V"], text=True).strip(),
          "pyelftools", elftools.__version__, "capstone", capstone.__version__, flush=True)
    for path in [manifest, manifest.with_name("Cargo.lock"), HERE / "ip_drop.rs",
                 Path("src/node115-base/src/l1_map.rs")]:
        print(path, digest(path.read_bytes()), flush=True)
    print(*flags, "--out-dir work/<temporary> (twice)", flush=True)
    builds = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir="work") as out:
            subprocess.run(flags + ["--out-dir", out], check=True)
            objects = {o.name: o.read_bytes() for o in sorted(Path(out).glob("*.o"))}
            builds.append(objects)
            print(len(objects), "objects, concatenated SHA256", digest(b"".join(objects.values())), flush=True)
    assert builds[0] == builds[1]
    return [ELFFile(BytesIO(b)) for b in builds[0].values()]


def unwind(obj, section, image, row):
    # Match both relocations of this zPLR FDE, not just its length.
    eh = obj.get_section_by_name(".eh_frame").data()
    reloc = obj.get_section_by_name(".rela.eh_frame")
    syms = obj.get_section(reloc["sh_link"])
    links = {r["r_offset"]: syms.get_symbol(r["r_info_sym"])["st_shndx"]
             for r in reloc.iter_relocations() if r["r_info_type"] == 2 and r["r_addend"] == 0}
    pc, = [off for off, idx in links.items() if obj.get_section(idx).name == section.name]
    table = obj.get_section(links[pc + 9])
    assert table.name == section.name.replace(".text.", ".gcc_except_table.")
    lsda = table.data()
    assert image[row["lsda"]:row["lsda"] + len(lsda)] == lsda
    base = row["fde"]
    length, = struct.unpack_from("<I", eh, pc - 8)
    target_length, = struct.unpack_from("<I", image, base)
    assert (length, target_length) == (0x44, 0x40)
    assert eh[pc+4:pc+9] == image[base+12:base+17]
    cfi = eh[pc+13:pc-4+length]
    linked = image[base+21:base+4+target_length]
    assert cfi == linked + bytes(4)  # four extra DW_CFA_nop in the relocatable object
    print("linked CFI", linked.hex(), flush=True)
    print("FDE", hex(base), "CFI", cfi.hex(), "LSDA", hex(row["lsda"]), lsda.hex(), flush=True)


def compare(obj, section, start, target, helper=False):
    source = section.data()
    assert len(source) == len(target)
    rows, bindings, mask = [], [], set()
    rela = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(rela["sh_link"])
    for r in rela.iter_relocations():
        off, kind = r["r_offset"], r["r_info_type"]
        sym = symbols.get_symbol(r["r_info_sym"])
        symbol = sym.name or obj.get_section(sym["st_shndx"]).name
        if helper and "dying_next" in section.name:
            assert kind in (2, 9)
            mask.update(range(off, off+4))
            continue
        (dest, slot), = [v for k, v in BINDINGS.items() if k in symbol]
        assert r["r_addend"] == -4 and source[off:off+4] == bytes(4)
        if slot is None:
            assert kind == 4 and source[off-1] in (0xe8, 0xe9)
        else:
            assert kind == 9 and source[off-2:off] in (b"\xff\x15", b"\xff\x25")
        rows.append(dict(offset=off, kind=kind, width=4, addend=-4))
        bindings.append(dict(symbol=symbol, destination=dest, relative_addend=slot))
        mask.update(range(off, off+4))
        print(f"+{off:#x} kind={kind} {symbol} -> {dest:#x}", hex(slot) if slot else "direct", flush=True)
    assert len(mask) == 4*rela.num_relocations()

    if helper:
        diff = [i for i, (x, y) in enumerate(zip(source, target)) if i not in mask and x != y]
        print("helper", hex(start), len(source), "source", digest(source), "target", digest(target),
              "raw equal", sum(a == b for a, b in zip(source, target)),
              "unmasked differences", len(diff), "first", [hex(i) for i in diff[:5]], flush=True)
        if "dying_next" in section.name:
            assert diff
            return
        assert not diff

    def same(body):
        return (len(body) == len(source)
                and all(a == b for i, (a, b) in enumerate(zip(source, body)) if i not in mask)
                and all(start + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0]
                        == b["destination"] for r, b in zip(rows, bindings)))

    assert same(target) and not same(target[:-1]) and not same(target + b"\xcc")
    for i in range(len(target)):
        mutated = bytearray(target)
        mutated[i] ^= 1
        assert not same(mutated)
    raw = sum(a == b for a, b in zip(source, target))
    print("raw", raw, "/", len(source), "unmasked equal", len(source)-len(mask),
          "mutations rejected", len(target), "plus short and long", flush=True)
    return dict(raw_equal_bytes=raw, unmasked_equal_bytes=len(source)-len(mask),
                relocations=rows, bindings=bindings)


def replay():
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert digest(image) == SHA
    print("RE-001 #3906 node115", SHA, flush=True)
    objects = compile_probe()
    elf = ELFFile(BytesIO(image))
    segments = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]

    def read(va, n):
        off, = [s["p_offset"] + va - s["p_vaddr"] for s in segments
                if s["p_vaddr"] <= va and va+n <= s["p_vaddr"] + s["p_filesz"]]
        return image[off:off+n]

    for name in (".gcc_except_table", ".eh_frame"):
        sec = elf.get_section_by_name(name)
        assert sec["sh_addr"] == sec["sh_offset"]
    frames = {r["start"]: r for r in eh_frame_records(image)[1]}
    rel = elf.get_section_by_name(".rela.dyn")
    slots = {a: addend for a, info, addend in struct.iter_unpack("<QQq", rel.data()) if info == 8}
    assert read(0x63f0a50, 6) == bytes.fromhex("ff2522d70f00")
    plt = elf.get_section_by_name(".rela.plt")
    imp, = [r for r in plt.iter_relocations() if r["r_offset"] == 0x64ee178]
    assert elf.get_section(plt["sh_link"]).get_symbol(imp["r_info_sym"]).name == "_Unwind_Resume"
    for dest, final in BINDINGS.values():
        if final:
            assert slots[dest] == final
        assert (final or dest) in frames or dest == 0x63f0a50

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    records, blob = [], b""
    for stem, wrapper, vt, start, end, poll, size, name in CASES:
        assert slots[vt] == start and slots[vt+24] == poll and poll in frames
        assert struct.unpack("<QQ", read(vt+8, 16)) == (size, 8)
        assert frames[wrapper]["end"] == 0x5a7e539 and frames[poll]["end"] == 0x5a7f395
        for base, offsets in [(wrapper, [0xc, 0x13, 0x25, 0x2c, 0x58, 0x71, 0x7d, 0x8a, 0x94,
                                        0x99, 0xa1, 0xac, 0xb7, 0xbe, 0xd9, 0xde, 0x111]),
                              (poll, [0x23, 0x49, 0xd8, 0xdc, 0xe3, 0xf2, 0x104, 0x10d,
                                      0x1f8, 0x2d3, 0x336, 0x9c9, 0xcd4])]:
            decoded = {i.address-base: i for i in md.disasm(read(base, frames[base]["end"]-base), base)}
            for off in offsets:
                ins = decoded[off]
                print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str, flush=True)
        refs = {}
        for ins in md.disasm(read(wrapper, frames[wrapper]["end"]-wrapper), wrapper):
            if ins.mnemonic == "lea" and ins.operands[1].mem.base == capstone.x86.X86_REG_RIP:
                refs.setdefault(ins.address + ins.size + ins.disp, []).append(hex(ins.address))
            if ins.mnemonic == "call" and ins.operands[0].type == capstone.x86.X86_OP_IMM:
                refs.setdefault(ins.operands[0].imm, []).append(hex(ins.address))
        assert refs[0x15d6730] == ["0x5a7e471"] and refs[0x521b4d0] == ["0x5a7e3b8"]
        assert refs[start] == ["0x5a7e526"] and refs[vt] == ["0x5a7e45d", "0x5a7e4da"]
        literal, = [v for v in refs if read(v, len(name)) == name]
        print(name.decode(), "vtable", hex(vt), refs[vt], "name", hex(literal), refs[literal],
              "direct drop", refs[start], "poll", hex(poll), "layout", size, 8, flush=True)
        row = frames[start]
        assert row["end"] == end and read(end, 1) == b"\xcc"
        target = read(start, end-start)
        (obj, sym), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                       if "drop_in_place" in s.name and f"ip_drop..{stem}.." in s.name and s["st_size"]]
        section = obj.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and sym["st_size"] == section.data_size
        print(hex(start), hex(end), "target", digest(target), "object body", digest(section.data()), flush=True)
        unwind(obj, section, image, row)
        result = compare(obj, section, start, target)
        helpers = {b["destination"]: b["symbol"] for b in result["bindings"]
                   if b["destination"] in (0x5242510, 0x5a3ed30, 0x5a3dbd0, 0x51dc470, 0x51ded00, 0x51df460)}
        assert len(helpers) == 6
        for va, symbol in sorted(helpers.items()):
            (owner, body), = [(o, s) for o in objects for s in o.iter_sections()
                              if s.name == ".text." + symbol.removeprefix(".text.")]
            compare(owner, body, va, read(va, frames[va]["end"] - va), helper=True)
        records.append(dict(start=start, end=end, label=name.decode(), symbol=sym.name,
                            source_offset=len(blob), source_body_sha256=digest(section.data()),
                            target_body_sha256=digest(target), **result))
        blob += section.data()
    return records, blob


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use python3 replay.py [--register] with assertions enabled")
    records, blob = replay()
    ev, bodies = HERE / "windows.json", HERE / "bodies.bin"
    doc = dict(target_sha256=SHA, records=records)
    outputs = {ev: (json.dumps(doc, indent=2) + "\n").encode(), bodies: blob}
    pins = {str(k): digest(v) for k, v in outputs.items()}
    rows = []
    for i, r in enumerate(records):
        rows.append(dict(id=f'node115-foundation-ip-drop-{r["start"]:x}',
                         label=f'core drop_in_place for "{r["label"]}" launch future (layout witness)',
                         component="foundation", dependency="rust-core", target="node115",
                         start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
                         source=dict(path=str(bodies), encoding="binary", offset=r["source_offset"],
                                     body_sha256=r["source_body_sha256"]),
                         source_kind="rustc 1.95.0 object, layout-equivalent async drop glue",
                         boundary_basis="Complete .text FDE with vtable and direct launch cleanup xrefs",
                         evidence=str(ev), relocations=dict(path=str(ev), pointer=["records", i, "relocations"])))
    registry = load()
    for r in rows:
        for w in registry["windows"]:
            if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > r["start"]:
                assert r == w, w["id"]
    if "--register" in sys.argv:
        for path, data in outputs.items():
            path.write_bytes(data)
        upsert_windows(rows, shard=SHARD, evidence=pins)
    else:
        assert all(path.read_bytes() == data for path, data in outputs.items())
        assert all(registry["evidence_sha256"][k] == v for k, v in pins.items())
        assert all(row in registry["windows"] for row in rows)
    print("verified", len(rows), "rust-core windows", len(blob), "bytes", flush=True)


if __name__ == "__main__":
    main()
