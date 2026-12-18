"""RE-009 #3923. Compare complete LtHash erase and update callers offline."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-checkpoint-execution"))
from verify import ROOT, Target, compare, operands, require, sha
from vaults_registry_i3925 import load, upsert_windows

sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-hash-batch-identity"))
from links import imports

FLAGS = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
         "--crate-type=lib", "-O", "-Coverflow-checks=true", "--emit=obj", "probe.rs"]
PROBE = HERE.parent / "RE-009-node115-abci-root-node-drop/probe.rs"
SPECS = {
    "remove_slot": (0x3c27a20, 0x3c27b98, [(0x38c3240, 0x38c364d), (0x434d2c0, 0x434d749),
                                          (0x434d2c0, 0x434d7e5), (0x434d2c0, 0x434d875)]),
    "remove_account": (0x3c27ba0, 0x3c27d08, [(0x38c2a40, 0x38c2d1b), (0x38c3240, 0x38c34f9),
                                             (0x434d2c0, 0x434d713)]),
    "remove_batch": (0x3c27d10, 0x3c27f22, [(0x38c2a40, 0x38c2d49), (0x38c3240, 0x38c352a),
                                           (0x434d2c0, 0x434d739)]),
    "update": (0x3c287d0, 0x3c28a81, [(0x38c3240, 0x38c3809), (0x434d2c0, 0x434d706),
                                     (0x434d2c0, 0x434d7d8), (0x434d2c0, 0x434d868)]),
}
ROLES = {0x3d4a1f0: "scan", 0x7b3784: "cleanup_table", 0x3d4c440: "batch",
         0x3cfb490: "drop_rows", 0x63f0a50: "_Unwind_Resume", 0x64df4c0: "panic_in_cleanup",
         0x3d48700: "slot_read", 0x3d48970: "account_read", 0x64df4a0: "sdallocx",
         0x3c29370: "slot_entry", 0x3c29090: "account_entry", 0x36c6100: "expand",
         0x3d4c6a0: "erase_slot", 0x3d4c310: "erase_account", 0x3d49270: "store"}


def build(out):
    require(sha(PROBE.read_bytes()) == "1f89570c96e810ab096f600c49af190b0b4c952a4493f1c488efc58a0d656d38",
            "allocator provenance")
    (out / "allocator.rs").write_text(PROBE.read_text().split("use std::io::")[0])
    (out / "probe.rs").write_bytes((HERE / "probe.rs").read_bytes())
    subprocess.run(FLAGS, check=True, cwd=out)
    return (out / "probe.o").read_bytes()


def relocs(elf, section):
    syms = elf.get_section_by_name(".symtab")
    table = elf.get_section_by_name(".rela" + section)
    require(elf.get_section(table["sh_info"]).name == section, section)
    for r in table.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], r["r_addend"], sym.name or elf.get_section(sym["st_shndx"]).name


def frame(t, start, elf, section):
    record = t.fdes[start]
    require((record["lsda"] is not None) == (start == 0x3c27d10), "unexpected LSDA")
    off, = [i - 8 for i, kind, add, ref in relocs(elf, ".eh_frame")
            if ref == section and kind == 2 and add == 0]
    source = elf.get_section_by_name(".eh_frame").data()

    def entry(read, addr):
        return read(addr, 4 + int.from_bytes(read(addr, 4), "little"))

    def read(i, n):
        return source[i:i+n]

    fde = entry(read, off)
    cie = entry(read, off + 4 - int.from_bytes(fde[4:8], "little"))
    target = entry(t.read, record["fde"])
    target_cie = entry(t.read, record["cie"])
    extra = {}
    if record["lsda"] is not None:
        refs = {i: ref for i, kind, add, ref in relocs(elf, ".eh_frame") if kind == 2 and add == 0}
        cie_off = off + 4 - int.from_bytes(fde[4:8], "little")
        require(refs[cie_off + 19] == "DW.ref.rust_eh_personality" and
                refs[off + 17] == ".gcc_except_table.remove_batch", "exception refs")
        slot = record["cie"] + 19 + struct.unpack_from("<i", target_cie, 19)[0]
        require(t.relative[slot] == 0x5cad7b0, "target personality")
        lsda = elf.get_section_by_name(refs[off + 17]).data()
        require(t.read(record["lsda"], len(lsda)) == lsda, "LSDA")
        extra.update(lsda_hex=lsda.hex(), personality_slot=slot, personality=t.relative[slot])
        require(cie[:19] + cie[23:] == target_cie[:19] + target_cie[23:], "exception CIE")
    else:
        require(cie == target_cie, "CIE mismatch")
    # Ignore only the CIE distance, relocated initial PC and trailing DW_CFA_nop padding.
    def cfi(data):
        return (data[12:17] + data[21:] if extra else data[12:]).rstrip(b"\0")

    require(cfi(fde) == cfi(target), "CFI mismatch")
    return dict(cie_bytes=cie.hex(), object_fde=fde.hex(), target_fde=target.hex(), **extra, **record)


def edges(t, va, data):
    return operands(t.disassemble(va, data), va, va + len(data))


def dispatch(t, elf, dest, start):
    refs = sorted(relocs(elf, ".rodata.remove_batch"))
    require(len(refs) == 6, "dispatch arity")
    offsets = []
    for index, (off, kind, add, symbol) in enumerate(refs):
        require(kind == 2 and off == index * 4 and symbol == ".text.remove_batch", "dispatch field")
        offsets.append(add - off)
    raw = t.read(dest, 24)
    require(offsets == [dest + d - start for d in struct.unpack("<6i", raw)] == [125, 125, 117, 102, 102, 125], "dispatch")
    return dict(target_hex=raw.hex(), targets=[start + i for i in offsets], object_relocations=refs)


def measure(t, elf, name, start, end, callers, source_offset):
    sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
    sec = elf.get_section(sym["st_shndx"])
    body = t.body(start)
    src = sec.data()
    require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
            sec.name == ".text." + name and len(src) == sym["st_size"] == len(body) == end-start, name)
    for caller, site in callers:
        require(any(i.address == site and i.mnemonic == "call" and dest == start
                    for i, dest in edges(t, caller, t.body(caller)).values()), hex(site))
    fields = edges(t, start, body)
    rows = []
    table = None
    for target_offset, (offset, kind, addend, symbol) in zip(
            sorted(fields), sorted(relocs(elf, sec.name)), strict=True):
        insn, dest = fields[target_offset]
        role = ROLES[dest]
        require(insn.mnemonic == ("lea" if kind == 2 else "call") and addend == -4 and src[offset:offset+4] == bytes(4), offset)
        if role == "cleanup_table":
            require(kind == 2 and symbol == ".rodata.remove_batch", symbol)
            table = dispatch(t, elf, dest, start)
        elif role == "drop_rows":
            require(kind == 4 and "drop_in_place$LT$alloc..vec..Vec" in symbol and "probe..Error" in symbol
                    and t.body(dest), symbol)
        elif role == "_Unwind_Resume":
            require(kind == 4 and symbol == imports(t)[dest] == role, symbol)
        elif role == "panic_in_cleanup":
            require(kind == 9 and symbol.endswith(role) and t.relative[dest] == 0x1680cab, symbol)
        elif role == "sdallocx":
            require(kind == 9 and symbol == role and t.relative[dest] == 0x635de30, symbol)
        else:
            require(kind == 4 and symbol.startswith(f".text._ZN5probe{len(role)}{role}17h"), symbol)
            require(t.body(dest), role)
        rows.append(dict(offset=offset, target_offset=target_offset, kind=kind, width=4, addend=addend, symbol=symbol, role=role,
                         site=insn.address, destination=dest, resolved=t.relative.get(dest, dest)))
    aligned = all(r["offset"] == r["target_offset"] for r in rows)
    require(aligned == (name != "update"), "call alignment")
    indirect, = [i.address for i in t.disassemble(start, body)
                 if i.mnemonic == "call" and i.op_str == "qword ptr [rax]"]
    result = compare(src, body, rows if aligned else [])
    qualified = name != "update"
    require(result["relocation_qualified"] == qualified, result)
    if qualified:
        # Mutate both control flow and arithmetic independently.
        for pos in [0, body.index(bytes.fromhex("660ff9c1")) + 2]:
            bad = bytearray(body)
            bad[pos] ^= 1
            require(not compare(src, bad, rows)["relocation_qualified"], "code mutation")
        for offset in fields:
            bad = bytearray(body)
            bad[offset] ^= 1
            require(compare(src, bad, rows)["relocation_qualified"] and
                    edges(t, start, bad)[offset][1] != fields[offset][1], "destination mutation")
        try:
            compare(src[:-1], body, rows)
        except ValueError:
            pass
        else:
            raise ValueError("truncation passed")
    return dict(name=name, start=start, end=end, callers=callers, unwind=frame(t, start, elf, sec.name),
                source_offset=source_offset, source_body_sha256=sha(src), target_sha256=sha(body),
                relocations=rows, dispatch=table, dynamic_cleanup=indirect, comparison=result), src


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--measure", action="store_true")
    args = parser.parse_args()
    t = Target()
    print("RE-009 #3923 Linux x86-64 node #115", sha(t.data))
    print(" ".join(FLAGS))
    records = []
    blob = b""
    with TemporaryDirectory(dir=ROOT / "work") as a, TemporaryDirectory(dir=ROOT / "work") as b:
        obj = build(Path(a))
        require(obj == build(Path(b)), "object changed")
        print("two identical objects", sha(obj))
        with (Path(a) / "probe.o").open("rb") as f:
            elf = ELFFile(f)
            require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object")
            for name, spec in SPECS.items():
                row, src = measure(t, elf, name, *spec, len(blob))
                records.append(row)
                blob += src
                m = row["comparison"]
                print(name, hex(row["start"]), hex(row["end"]), "raw", m["raw_equal_bytes"], "/",
                      len(src), f"outside relocations {m['equal_non_relocation_bytes']} / {m['non_relocation_bytes']}"
                      if m["relocation_qualified"] else "no shared mask", "CFI equal,", "LSDA equal" if row["dispatch"] else "LSDA absent")
                print("callers", [hex(site) for _, site in row["callers"]])
                for r in row["relocations"]:
                    print(hex(r["site"]), r["role"], hex(r["destination"]), hex(r["resolved"]))
                if row["dispatch"]:
                    print("dispatch", list(map(hex, row["dispatch"]["targets"])))
                print("dynamic cleanup", hex(row["dynamic_cleanup"]))
                if m["relocation_qualified"]:
                    print("reject truncation, entry and psubw changes, all masked operand mutations")
                else:
                    print("unaligned calls, raw differences only", m["non_relocation_difference_offsets"])
    data = dict(node115_sha256=sha(t.data), rustc=FLAGS, probe_sha256=sha((HERE / "probe.rs").read_bytes()),
                object_sha256=sha(obj), records=records)
    files = {"records.json": (json.dumps(data, indent=2) + "\n").encode(), "objects.bin": blob}
    if args.measure:
        return
    pins = {str((HERE / k).relative_to(ROOT)): sha(v) for k, v in files.items()}
    evidence, source = pins
    registry = load()
    windows = []
    for index, r in enumerate(records):
        if not r["comparison"]["relocation_qualified"]:
            continue
        start, end = r["start"], r["end"]
        window = dict(id=f"node115-fp-abci-lthash-erase-{start:x}", component="abci", target="node115",
                      start=start, end=end, label=f"ABCI LtHash {r['name']} ({start:#x})",
                      target_body_sha256=r["target_sha256"], evidence=evidence,
                      source_kind="Independent Rust 1.95.0 LtHash erase probe with external DB and XOF boundaries",
                      boundary_basis="Complete node #115 .text FDE and ELF STT_FUNC with matching CFI",
                      relocations=dict(path=evidence, pointer=["records", index, "relocations"]),
                      source=dict(path=source, encoding="binary", offset=r["source_offset"], length=end-start,
                                  body_sha256=r["source_body_sha256"]))
        hits = [w for w in registry["windows"] if w["target"] == "node115" and
                w["end"] > start and w["start"] < end]
        if args.register:
            require(not hits or hits == [window], "overlap")
        else:
            hit, = hits
            while hit != window and "prior_candidate" in hit:
                hit = hit["prior_candidate"]
            require(hit == window, "registry drift")
        windows.append(window)
    if args.register:
        for path, contents in files.items():
            (HERE / path).write_bytes(contents)
        upsert_windows(windows, shard="research/byte-windows/fp-abci.json", evidence=pins)
    else:
        for path, contents in files.items():
            require((HERE / path).read_bytes() == contents, path)
        require(all(registry["evidence_sha256"][k] == v for k, v in pins.items()), "pins")
    print("PASS, three deletion windows only", pins)


if __name__ == "__main__":
    main()
