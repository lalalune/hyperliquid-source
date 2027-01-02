"""RE-009 #3923. Static ThinLTO comparison of the root leaf writer and error drop."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-hash-batch-identity"))
from check import ROOT, Target, compare, operands, require, sha
from links import imports
from vaults_registry_i3925 import load, upsert_windows

LEAF, ERROR = 0x41D4490, 0x41C6FF0
PREVIOUS = HERE.parent / "RE-009-node115-abci-root-node-drop/probe.rs"
FLAGS = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--crate-type=bin",
         "-O", "-Csymbol-mangling-version=v0", "-Clto=thin", "--edition=2024", "-Ccodegen-units=2", "-Coverflow-checks=true",
         "-Cllvm-args=-threads=4", "-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
GOT = {
    0x64DF510: ("update", 0x160B3A0),
    0x64DF570: ("slice_index_fail", 0x16817E0),
    0x64DF578: ("BufGuard", 0x5CAA040),
    0x64DF4C0: ("panic_in_cleanup", 0x1680CAB),
    0x64DF4A0: ("sdallocx", 0x635DE30),
}


def build(out, control=False):
    require(sha(PREVIOUS.read_bytes()) == "1f89570c96e810ab096f600c49af190b0b4c952a4493f1c488efc58a0d656d38",
            "root node layout probe changed")
    src = PREVIOUS.read_text()
    src = (src[:src.index("impl Write for Sink")] + (HERE / "writer.rs").read_text()
           + src[src.index("pub type Payload"):])
    path = "std::ptr::drop_in_place" if control else "cleanup::error_drop"
    src = src.replace("fn main() {", "fn main() {\n    std::hint::black_box("
                      + path + "::<std::io::Error> as *const ());")
    (out / "leaf.rs").write_text(src)
    subprocess.run([*FLAGS, "-Adead_code", "leaf.rs"], cwd=out, check=True)
    found = {}
    for obj in out.glob("leaf.leaf.*.rcgu.o"):
        with obj.open("rb") as f:
            elf = ELFFile(f)
            require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", obj)
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if "BufWriter" in sym.name and "4Sink" in sym.name and "4drop" in sym.name:
                    va = LEAF
                elif not control and "drop_in_place" in sym.name and "5error5Error" in sym.name:
                    va = ERROR
                else:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                require(va not in found and sym["st_value"] == 0 and sym["st_size"] == sec.data_size
                        and sec.name == ".text." + sym.name, sym.name)
                rela = elf.get_section_by_name(".rela" + sec.name)
                require(rela["sh_info"] == sym["st_shndx"], "wrong relocation section")
                rows = []
                for r in rela.iter_relocations():
                    ref = syms.get_symbol(r["r_info_sym"])
                    name = ref.name or elf.get_section(ref["st_shndx"]).name
                    require(r["r_addend"] == -4, name)
                    rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                     addend=r["r_addend"], symbol=name))
                found[va] = (sym.name, sec.data(), rows)
    return found


def linked_constants(out, name, rows):
    # Read the probe linker's *own* data records, including the pointed-to bytes.
    with (out / "leaf").open("rb") as f:
        elf = ELFFile(f)
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
        rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8}

        def read(va, n):
            offset, = elf.address_offsets(va, n)
            f.seek(offset)
            return f.read(n)

        result = {}
        for r in rows:
            if r["kind"] == 2:
                p = sym["st_value"] + r["offset"]
                dest = p + 4 + struct.unpack("<i", read(p, 4))[0]
                result[r["offset"]] = constant(read, rel, dest)
        return result


def constant(read, rel, va):
    size, line, col = struct.unpack("<QII", read(va + 8, 16))
    require(0 < size < 256, "bad constant size")
    return [read(rel[va], size).decode(), line, col]


def edges(t, va, body):
    return {k: (i.address, dest) for k, (i, dest) in
            operands(t.disassemble(va, body), va, va + len(body)).items()}


def unwind(t, va, out, name):
    # Identify the source FDE via its relocation to this exact function.
    obj, = [p for p in out.glob("leaf.leaf.*.rcgu.o") if (".text." + name + "\0").encode() in p.read_bytes()]
    with obj.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        rel = {}
        for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            if r["r_info_type"] == 2 and r["r_addend"] == 0:
                rel[r["r_offset"]] = sym.name or elf.get_section(sym["st_shndx"]).name
        pc, = [p for p, ref in rel.items() if ref == ".text." + name]
        table = ".gcc_except_table." + name
        require(rel[pc + 9] == table, "LSDA relocation")
        lsda = elf.get_section_by_name(table).data()
        eh = elf.get_section_by_name(".eh_frame").data()
    fde = pc - 8
    cie = pc - 4 - struct.unpack_from("<I", eh, pc - 4)[0]
    require(rel[cie + 19] == "DW.ref.rust_eh_personality", "source personality")
    rec = t.fdes[va]
    for off, key, spans in [(fde, "fde", [(4, 12), (17, 21)]), (cie, "cie", [(19, 23)])]:
        size = 4 + struct.unpack_from("<I", eh, off)[0]
        source = bytearray(eh[off:off + size])
        native = bytearray(t.read(rec[key], size))
        for start, end in spans:
            source[start:end] = native[start:end] = bytes(end - start)
        require(source == native, key + " mismatch")
    slot = rec["cie"] + 19
    slot += struct.unpack("<i", t.read(slot, 4))[0]
    require(t.relative[slot] == 0x5CAD7B0, "target personality")
    require(t.read(rec["lsda"], len(lsda)) == lsda, "LSDA mismatch")
    return dict(lsda_hex=lsda.hex(), personality_slot=hex(slot), target_personality=hex(t.relative[slot]))


def check(t, out):
    compiled = build(out)
    constants = linked_constants(out, compiled[LEAF][0], compiled[LEAF][2])
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".dynsym")
        slot, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                 if r["r_offset"] == 0x64DF568 and r["r_info_type"] == 6]
        require(symtab.get_symbol(slot["r_info_sym"]).name == "memmove", "memmove")
    plt = imports(t)
    records, bodies = [], b""
    for va, size, count in [(LEAF, 348, 14), (ERROR, 209, 5)]:
        name, source, rows = compiled[va]
        body = t.body(va)
        require(len(body) == len(source) == size and len(rows) == count, name)
        result = compare(source, body, rows)
        require(result["relocation_qualified"], result)
        native = edges(t, va, body)
        require(set(native) == {r["offset"] for r in rows}, native)
        for r in rows:
            off, kind, ref = r["offset"], r["kind"], r["symbol"]
            site, dest = native[off]
            r.update(site=hex(site), destination=hex(dest))
            if kind == 2:
                require(dest in (0x64820E0, 0x64C34D0, 0x64C3960), r)
                value = constant(t.read, t.relative, dest)
                require(value == constants[off], (value, constants[off]))
                r["constant"] = value
            elif kind == 4:
                expected = ".text." + compiled[ERROR][0] if dest == ERROR else plt[dest]
                require(ref == expected and dest in (ERROR, 0x63F0A50), r)
            elif kind == 9 and dest == 0x64DF568:
                require(ref == "memmove", r)
            else:
                token, addr = GOT[dest]
                require(kind == 9 and token in ref and t.relative[dest] == addr, r)
                r["resolved"] = hex(addr)
            corrupt = bytearray(body)
            corrupt[off] ^= 1
            require(compare(source, corrupt, rows)["relocation_qualified"]
                    and edges(t, va, corrupt) != native, "masked destination control")
        for pos in [0, size - 5]:
            bad = bytearray(body)
            bad[pos] ^= 1
            require(not compare(source, bad, rows)["relocation_qualified"], "opcode control")
        try:
            compare(source[:-1], body, rows)
        except ValueError:
            pass
        else:
            raise ValueError("truncated function accepted")
        records.append(dict(fde=t.fdes[va], symbol=name, source_offset=len(bodies),
                            start=va, end=va + size, unwind=unwind(t, va, out, name),
                            source_body_sha256=sha(source), target_sha256=sha(body),
                            relocations=rows, comparison=result))
        bodies += source
    return records, bodies


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    t = Target()
    print("RE-009 #3923 node #115", sha(t.data))
    print(" ".join(FLAGS + ["-Adead_code", "leaf.rs"]))
    xrefs = []
    for caller, site in [(0x41C70D0, 0x41C710C), (0x3D95590, 0x3D955CC)]:
        require((site, LEAF) in edges(t, caller, t.body(caller)).values(), hex(site))
        xrefs.append([hex(caller), hex(site)])
    print("root slot calls", xrefs)
    with TemporaryDirectory(dir=ROOT / "work") as tmp:
        records, bodies = check(t, Path(tmp))
    for rec in records:
        print("CFI equal, LSDA equal", rec["unwind"])
        m = rec["comparison"]
        print(hex(rec["fde"]["start"]), "size", m["bytes"], "raw equal", m["raw_equal_bytes"],
              "non-relocation equal", m["equal_non_relocation_bytes"], "/", m["non_relocation_bytes"])
        print("rejected truncation, two opcode mutations and", len(rec["relocations"]), "operand mutations")
        for r in rec["relocations"]:
            print(r["site"], r["destination"], r.get("resolved", ""), r.get("constant", r["symbol"]))
    with TemporaryDirectory(dir=ROOT / "work") as tmp:
        _, negative, _ = build(Path(tmp), control=True)[LEAF]
    print("direct drop pointer control", len(negative), "bytes", sha(negative))
    require(len(negative) != len(t.body(LEAF)), "control now needs a full comparison")
    doc = dict(node115_sha256=sha(t.data), flags=FLAGS, callers=xrefs, records=records)
    files = {"compiled.json": (json.dumps(doc, indent=2) + "\n").encode(), "bodies.bin": bodies}
    pins = {}
    for file, data in files.items():
        pins[str((HERE / file).relative_to(ROOT))] = sha(data)
        print(file, sha(data))
    evidence, source = pins
    row = records[0]
    window = dict(id="node115-fp-abci-root-leaf-drop-41d4490", target="node115", component="abci",
                  start=LEAF, end=row["fde"]["end"], target_body_sha256=row["target_sha256"],
                  label="ABCI root leaf BufWriter drop (0x41d4490)",
                  source_kind="Independent Rust 1.95.0 root leaf layout probe with std BufWriter",
                  boundary_basis="Full node #115 .text FDE and complete ThinLTO STT_FUNC",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]),
                  source=dict(path=source, encoding="binary", offset=0, length=len(t.body(LEAF)),
                              body_sha256=row["source_body_sha256"]))
    registry = load()
    hits = [w for w in registry["windows"] if w["target"] == "node115"
            and w["start"] < window["end"] and w["end"] > LEAF]
    if args.register:
        require(not hits or hits == [window], "overlap with existing window")
        for file, data in files.items():
            (HERE / file).write_bytes(data)
        upsert_windows([window], shard="research/byte-windows/fp-abci.json", evidence=pins)
    else:
        require(len(hits) == 1, "missing or duplicate window")
        hit = hits[0]
        while hit != window and "prior_candidate" in hit:
            hit = hit["prior_candidate"]
        require(hit == window, "different registration")
        for file, data in files.items():
            require((HERE / file).read_bytes() == data, file)
        require(all(registry["evidence_sha256"].get(k) == v for k, v in pins.items()), "index pins")
    print("PASS, only 0x41d4490 credited")


if __name__ == "__main__":
    main()
