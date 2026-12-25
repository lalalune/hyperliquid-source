"""Static #115 placement check. Only run the locally built Rust test."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).parent
SRC = Path("src/node115-risk-side-margin-swap")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SWAP, PRED = 0x4483920, 0x421a520


def build(tmp):
    out = tmp / "release"
    for path in (SRC, Path("src/l1-shared")):
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                        "-j2", "--quiet", "--target-dir", tmp, "--manifest-path", path / "Cargo.toml"],
                       check=True)
    deps = out / "deps"
    index, = deps.glob("libindexmap-*.rlib")
    rust = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Ccodegen-units=1",
            "-Coverflow-checks=yes", f"-Ldependency={deps}", f"-Ldependency={tmp}"]
    libs = rust + ["--crate-type=rlib", "--emit=obj,link", "--out-dir", tmp]
    shared = f"l1_shared={out}/libl1_shared.rlib"
    subprocess.run(libs + ["--crate-name", "resolved", SRC / "sink/src/resolved.rs",
                           "--extern", shared, "--extern", f"diagnostics={out}/libside_margin_sink.rlib"],
                   check=True)
    subprocess.run(libs + ["--crate-name", "side_margin_l1", SRC / "l1/src/lib.rs",
                           "--extern", f"indexmap={index}", "--extern", f"side_margin_sink={tmp}/libresolved.rlib"],
                   check=True)
    subprocess.run(rust + [HERE / "check.rs", "--extern", shared, "--extern", f"indexmap={index}",
                           "--extern", f"resolved={tmp}/libresolved.rlib",
                           "--extern", f"side_margin_l1={tmp}/libside_margin_l1.rlib",
                           "-o", tmp / "check"], check=True)
    print(subprocess.check_output([tmp / "check"], text=True).strip())
    return [ELFFile(BytesIO((tmp / f"{name}.o").read_bytes())) for name in ("resolved", "side_margin_l1")]


def relocations(obj, section):
    table = obj.get_section_by_name(".rela" + section.name)
    syms = obj.get_section(table["sh_link"])
    for r in table.iter_relocations():
        yield r["r_offset"], r["r_info_type"], r["r_addend"], syms.get_symbol(r["r_info_sym"])


def body(obj, needle):
    sym, = (s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if needle in s.name and s["st_info"]["type"] == "STT_FUNC")
    sec = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
    print(sym.name, sec.data().hex())
    return sym.name, sec.data(), list(relocations(obj, sec))


def compare(base, code, target, fields):
    # Compare values directly. No modification of either machine code buffer.
    assert len(code) == len(target)
    cursor = 0
    for off, dest, addend in fields:
        assert cursor <= off and code[cursor:off] == target[cursor:off]
        assert code[off:off+4] == bytes(4)
        expected = dest + addend - (base + off)
        assert struct.unpack_from("<i", target, off)[0] == expected, "displacement"
        cursor = off + 4
    assert code[cursor:] == target[cursor:]
    print(hex(base), "raw differences", sum(a != b for a, b in zip(code, target)),
          "placed", len(code), "of", len(target), "fields", len(fields))


def main():
    image = NODE.read_bytes()
    assert sha256(image).hexdigest() == SHA
    print("node #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    assert "host: x86_64-unknown-linux-gnu" in version
    print(version.splitlines()[0])
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        pred, swap = build(Path(tmp))

    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    ro = elf.get_section_by_name(".rodata")
    data = ro.data()
    rela = elf.get_section_by_name(".rela.dyn").data()
    dyn = {a: v for a, kind, v in struct.iter_unpack("<QQq", rela) if kind == 8}
    fdes = eh_frame_records(image)[1]
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {}
    bodies = {}
    for start, stop in [(0x447fe90, 0x44810cf), (0x4483500, 0x4483860), (0x4483860, 0x448391d),
                        (SWAP, 0x4483baa), (PRED, 0x421a67b)]:
        assert [r["end"] for r in fdes if r["start"] == start] == [stop]
        pos = start + text["sh_offset"] - text["sh_addr"]
        bodies[start] = image[pos:pos+stop-start]
        decoded = list(md.disasm(bodies[start], start))
        assert decoded[-1].address + decoded[-1].size == stop
        ins.update((i.address, i) for i in decoded)
        print("FDE", hex(start), hex(stop), len(decoded), "instructions")

    def peer(site, mnemonic, resolved=None):
        i = ins[site]
        assert i.mnemonic == mnemonic
        op = i.operands[-1]
        if op.type == cs.CS_OP_IMM:
            dest = op.imm
        else:
            assert op.mem.base == cs.x86.X86_REG_RIP
            dest = site + i.size + op.mem.disp
        if resolved is not None:
            assert dyn[dest] == resolved
        print(hex(site), mnemonic, i.op_str, "->", hex(dest), *(() if resolved is None else (hex(resolved),)))
        return dest

    peer(0x4480c14, "call", SWAP)
    pred_slot = peer(0x447ff23, "call", PRED)
    get, hashed, lookup = [peer(site, "call") for site in (0x4483871, 0x44838b3, 0x44838c4)]
    assert (get, hashed, lookup) == (0x47171f0, 0x47172c0, 0x3ed2d10)
    report = peer(0x4483778, "call", 0x4524e40)
    panic = peer(0x4483917, "call", 0x1680cbf)
    locations = {}
    for site in (0x448376c, 0x44837d2, 0x448390d):
        addr = peer(site, "lea")
        sec = elf.get_section_by_name(".data.rel.ro")
        length, line, col = struct.unpack_from("<QII", image, addr - sec["sh_addr"] + sec["sh_offset"] + 8)
        idx = dyn[addr] - ro["sh_addr"]
        name = data[idx:idx+length].split(b"/")[-1]
        locations[name, line, col] = addr

    symbol, code, rels = body(pred, "8reserved17h")
    assert len(rels) == 16
    fields = []
    for off, kind, add, sym in rels:
        sec = pred.get_section(sym["st_shndx"])
        assert kind == 2 and add == -4 and sec["sh_addralign"] == 16
        idx = sym["st_value"]
        literal = sec.data()[idx:idx+16]
        assert len(literal) == 16 and idx % 16 == 0
        hits = []
        pos = data.find(literal)
        while pos >= 0:
            if (ro["sh_addr"] + pos) % 16 == 0:
                hits.append(ro["sh_addr"] + pos)
            pos = data.find(literal, pos + 1)
        dest, = hits
        fields.append((off, dest, add))
        print(off, "PC32", add, sym.name, literal.hex(), hex(dest))
    compare(PRED, code, bodies[PRED], fields)

    _, code, rels = body(swap, "14swapped_margin17h")
    assert len(rels) == 12
    fields = []
    for off, kind, add, sym in rels:
        sec = None if sym["st_shndx"] == "SHN_UNDEF" else swap.get_section(sym["st_shndx"])
        label = sym.name or sec.name
        assert add == -4
        if kind == 9:
            if label == symbol:
                dest = pred_slot
            elif "14quantity_alert17h" in label:
                dest = report
            else:
                assert "panic_bounds_check" in label
                dest = panic
        elif kind == 4:
            dest, = [v for k, v in [("3get17h", get), ("4hash17h", hashed), ("12get_index_of17h", lookup)]
                     if k in label]
        else:
            assert kind == 2
            (at, typ, delta, path), = relocations(swap, sec)
            assert (at, typ) == (0, 1)
            idx = path["st_value"] + delta
            length, line, col = struct.unpack_from("<QII", sec.data(), 8)
            name = swap.get_section(path["st_shndx"]).data()[idx:idx+length].split(b"/")[-1]
            dest = locations[name, line, col]
            label += f" {name.decode()}:{line}:{col}"
        fields.append((off, dest, add))
        print(off, {9: "GOTPCREL", 4: "PLT32", 2: "PC32"}[kind], add, label, hex(dest))
    assert fields[0] == (35, pred_slot, -4)
    compare(SWAP, code, bodies[SWAP], fields)
    assert ins[0x4483947].mnemonic == "test" and ins[0x4483947].op_str == "al, al"
    assert ins[0x4483949].mnemonic == "jne"
    assert ins[0x4483b54].mnemonic == "xor" and ins[0x4483b54].op_str == "eax, eax"
    assert ins[0x4483949].operands[0].imm == 0x4483b54
    for site in (0x448393e, 0x4483941, 0x4483947, 0x4483949, 0x4483955, 0x4483b54, 0x4483b64):
        print(hex(site), f"{ins[site].mnemonic} {ins[site].op_str}".rstrip())

    # Corrupt the external placement record only. Both code inputs remain immutable.
    wrong = [(35, report, -4)] + fields[1:]
    try:
        compare(SWAP, code, bodies[SWAP], wrong)
    except AssertionError as err:
        assert str(err) == "displacement"
        print("control: wrong GOT slot rejected")
    else:
        raise AssertionError("accepted corrupted predicate binding")
    try:
        compare(SWAP, code[:-1], bodies[SWAP], fields)
    except AssertionError:
        print("control: truncated object body rejected")
    else:
        raise AssertionError("accepted truncated input")


if __name__ == "__main__":
    main()
