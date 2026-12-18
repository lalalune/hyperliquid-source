"""RE-010 #3919. Bind both iterator calls to the actual compiled record destructor."""
import argparse
import io
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

from partition import CASES, HERE, ROOT, c, definitions, event, flush, frame, require, specialized, verify


def extract(target, control):
    """Select actual symbols, including the extra jump in the control build."""
    found = {}
    for path in sorted((target/"release/deps").glob("exch.exch.*rcgu.o")):
        with path.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")

            def operands(section):
                values = []
                for r in elf.get_section_by_name(".rela"+section).iter_relocations():
                    ref = table.get_symbol(r["r_info_sym"])
                    if not ref.name:
                        require(ref["st_info"]["type"] == "STT_SECTION" and not ref["st_value"], "section")
                    values.append((r["r_offset"], r["r_info_type"], r["r_addend"],
                                   ref.name or elf.get_section(ref["st_shndx"]).name))
                return values

            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if "alloc..vec..into_iter..IntoIter$LT$T" in sym.name:
                    role = "iterator"
                elif "exch..Guard$u20$as" in sym.name:
                    role = "jump" if control else "record"
                elif control and "drop_in_place$LT$exch..Record$GT$" in sym.name:
                    role = "record"
                else:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                require(role not in found and not sym["st_value"] and sym["st_size"] == sec.data_size, "extent")
                require((sym["st_info"]["bind"] == "STB_LOCAL") == (control and role == "record"), "binding")
                func = sym.name, sec.data(), operands(sec.name)
                jumps = []
                if role == "record":
                    name = ".rodata."+sym.name
                    require(elf.get_section_by_name(name).data() == bytes(32), "table")
                    jumps = operands(name)
                found[role] = (func, *frame(elf, table, sym), jumps, path.name)
    return found


def build(directory, delta, control=False):
    directory.mkdir()
    probe = flush.prepare(directory, delta)
    specialized(probe)
    src = probe/"exch/src/lib.rs"
    field = "Whole(Entry, [u64; 8])"
    s = src.read_text().replace(field, "Whole(Entry, [u64; 8], std::marker::PhantomPinned)")
    if not control:
        s = s[:s.index("#[cfg(not(release_record))]")]+s[s.index("#[repr(transparent)]"):]
    src.write_text(s+(HERE/"guard.rs").read_text())
    manifest = probe/"Cargo.toml"
    manifest.write_text(manifest.read_text().replace("units = 16", "units = 8"))
    target = directory/"target"
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "1", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", manifest, "-p", "exch", "--lib",
                    "--target-dir", target, "--", "-Csave-temps", "--cfg", "extra_case"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"), check=True)
    return extract(target, control), definitions(target) if not control else None


def check(im, rows, addr, baseline, result, control):
    found, defs = result
    iterator = CASES[addr][2]
    func, cie, fde, lsda, _, obj = found["iterator"]
    rec = found["record"]
    require(obj != rec[-1], "separate definitions")
    guard = rec[0][0]
    fields = [(65, 4, guard, addr), (106, *flush.FREE), (144, 4, guard, addr),
              (176, *flush.FREE), (184, *event.RESUME), (190, *event.PANIC)]
    row, = [r for r in rows if r["start"] == iterator]
    detail = event.check(im, iterator, {iterator: func, addr: rec[0]}, [row], {iterator: fields})
    detail["frames"] = event.frames(im, iterator, row, cie, fde, lsda, (28, 15))
    detail.update(source=func[1].hex(), object=obj, guard_object=rec[-1])
    helpers = {}
    for _, kind, _, name in rec[0][2]:
        if kind == 4 and name != "_Unwind_Resume":
            f, _, owner, local, _ = defs[name]
            require(not local or owner == rec[-1], "local helper in wrong object")
            helpers[name] = f[1]
    joined = verify(im, rows, addr, (rec[:-1], helpers, defs), baseline)
    require(joined["caller"]["body"] == detail["target_hex"], "wrong caller")
    # The control exports a second drop pointer. Comparing just the two
    # instruction streams would accept it despite the intervening function.
    other = control["record"]
    jump, *_, unit = control["jump"]
    alt = control["iterator"][0]
    require(alt[1] == func[1] and other[0][1] == rec[0][1], "control bodies")
    require(unit == other[-1] and jump[1] == bytes.fromhex("e900000000")
            and jump[2] == [(1, 4, -4, ".text."+other[0][0])], "control tail jump")
    require([name for off, k, a, name in alt[2] if off in (65, 144) and (k, a) == (4, -4)]
            == [jump[0]]*2 and jump[0] != other[0][0], "control direct calls")
    require(not bytes.fromhex(joined["target_hex"]).startswith(jump[1][:1]), "unexpected tail jump")
    require(detail["frames"]["table"][1] == joined["caller"]["actions"], "iterator landing pads")
    print(hex(iterator), "both calls bind", hex(addr), "control has extra", len(jump[1]), "byte jump")
    detail["control"] = dict(iterator=alt[0], iterator_ops=alt[2], record=other[0][0],
                             iterator_sha256=c.digest(alt[1]), record_sha256=c.digest(other[0][1]),
                             jump=jump[0], jump_bytes=jump[1].hex(), jump_ops=jump[2], object=unit)
    detail["record"] = joined
    return detail


def resume(im):
    """Follow the exceptional exit all the way to its versioned dynamic import."""
    elf = c.ELFFile(io.BytesIO(im.blob))
    addr = event.RESUME[2]
    plt = elf.get_section_by_name(".plt")
    slots = elf.get_section_by_name(".got.plt")
    rel = elf.get_section_by_name(".rela.plt")
    syms = elf.get_section(rel["sh_link"])
    versions = elf.get_section_by_name(".gnu.version")
    require(syms.name == ".dynsym" and versions["sh_link"] == rel["sh_link"], "symbol table")
    offset = addr - plt["sh_addr"]
    code = plt.data()[offset:offset+16]
    require(offset == 32 and code[:2] == b"\xff\x25" and code[6] == 0x68 and code[11] == 0xe9,
            "PLT stub")
    slot = addr + 6 + struct.unpack_from("<i", code, 2)[0]
    index, = struct.unpack_from("<I", code, 7)
    require(index == 1 and addr + 16 + struct.unpack_from("<i", code, 12)[0] == plt["sh_addr"]
            and slot == 0x64ee178 and slots["sh_addr"] <= slot <= slots["sh_addr"]+slots["sh_size"]-8,
            "PLT destinations")
    row = rel.get_relocation(index)
    sym = row["r_info_sym"]
    fn = syms.get_symbol(sym)
    version = versions.get_symbol(sym)["ndx"]
    refs = [(v.name, aux.name) for v, auxes in elf.get_section_by_name(".gnu.version_r").iter_versions()
            for aux in auxes if aux["vna_other"] == version]
    require((row["r_offset"], row["r_info_type"], row["r_addend"], sym) == (slot, 7, 0, 6)
            and fn.name == "_Unwind_Resume" and fn["st_shndx"] == "SHN_UNDEF"
            and fn["st_info"]["type"] == "STT_FUNC" and version == 4
            and refs == [("libgcc_s.so.1", "GCC_3.0")], "versioned unwind import")
    print(hex(addr), "PLT", code.hex(), "JUMP_SLOT", hex(slot), fn.name, refs)
    return dict(plt=addr, stub=code.hex(), slot=slot, index=index, symbol=sym, name=fn.name,
                version=version, dependencies=refs, rela=rel.data()[24*index:24*(index+1)].hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    rows = c.eh_frame_records(im.blob)[1]
    baseline = json.loads((HERE/"census.json").read_text())
    slots = {0x64df4a0: 0x635de30, 0x64efa28: 0x5cad7b0, 0x64df4c0: 0x1680cab, 0x64df830: 0x1680c10}
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()) and baseline["target_sha256"] == c.TARGET, "inputs")
    print("node115", c.TARGET, "eight CGUs")
    unwind = resume(im)
    records = []
    for addr, (_, delta, *_) in CASES.items():
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            d = Path(tmp)
            result = build(d/"a", delta)
            require(result == build(d/"b", delta), "two builds")
            print(hex(addr), "two builds agree, delta", delta)
            records.append(check(im, rows, addr, baseline, result, build(d/"control", delta, True)[0]))
    data = (json.dumps(dict(target_sha256=c.TARGET, slots=slots, unwind=unwind, records=records), indent=2)+"\n").encode()
    archive = HERE/"chain.json"
    if args.save:
        archive.write_bytes(data)
    require(archive.read_bytes() == data, "chain archive")


if __name__ == "__main__":
    main()
