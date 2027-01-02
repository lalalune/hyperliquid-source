"""RE-009 #3923. Follow the exact local I/O cleanup called by the #115 root."""
import argparse
import io
import shutil
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-009-i3923-abci-root-digest").resolve()
sys.path.insert(0, str(BASE))
import digest as d
from digest import Target, h, require, sha, operands, SHA, START

ERROR = 0x41c6ff0
CALL = 0x165
CMD = d.CMD


def linked(out, root, drop):
    """Resolve the call in the final executable, where local names may repeat."""
    with (out / "target/release/l1_shared_hash").open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        data = text.data()
        syms = elf.get_section_by_name(".symtab")
        caller, = syms.get_symbol_by_name(root.name)
        choices = syms.get_symbol_by_name(drop.name)

        def body(sym, fn):
            i = sym["st_value"] - text["sh_addr"]
            require(sym["st_info"]["type"] == "STT_FUNC" and i >= 0, "linked symbol")
            b = data[i:i+sym["st_size"]]
            require(h.byte_progress.compare(fn.body, b, fn.relocations)["relocation_qualified"],
                    "link changed instructions")
            return b

        code = body(caller, root)
        require(code[CALL-1] == 0xe8, "expected call rel32")
        dest = caller["st_value"] + CALL + 4 + struct.unpack_from("<i", code, CALL)[0]
        callee, = [s for s in choices if s["st_value"] == dest]
        body(callee, drop)
        return dict(caller=hex(caller["st_value"]), called=hex(dest),
                    definitions=sorted((hex(s["st_value"]), s["st_size"]) for s in choices))


def frame(t, fn):
    e = ELFFile(io.BytesIO(fn.obj.data))
    symbols = e.get_section_by_name(".symtab")
    refs = {}
    for r in e.get_section_by_name(".rela.eh_frame").iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        if r["r_info_type"] == 2 and r["r_addend"] == 0:
            refs[r["r_offset"]] = sym.name or e.get_section(sym["st_shndx"]).name
    off, = [k-8 for k, name in refs.items() if name == ".text." + fn.name]
    data = e.get_section_by_name(".eh_frame").data()

    def entry(i):
        return data[i:i+4+struct.unpack_from("<I", data, i)[0]]

    def native(i):
        return t.read(i, 4 + int.from_bytes(t.read(i, 4), "little"))

    fde = entry(off)
    cie_off = off + 4 - struct.unpack_from("<I", fde, 4)[0]
    cie = entry(cie_off)
    target = t.fdes[ERROR]
    tf, tc = native(target["fde"]), native(target["cie"])
    require(refs[cie_off+19] == "DW.ref.rust_eh_personality", "personality reference")
    slot = target["cie"] + 19 + struct.unpack_from("<i", tc, 19)[0]
    require(t.relative[slot] == 0x5cad7b0, "personality slot")
    require(cie[:19]+cie[23:] == tc[:19]+tc[23:], "CIE")
    require(fde[12:17] == tf[12:17] and fde[21:].rstrip(b"\0") == tf[21:].rstrip(b"\0"), "CFI")
    require(refs[off+17] == ".gcc_except_table." + fn.name, "LSDA pointer")
    lsda = e.get_section_by_name(refs[off+17]).data()
    require(len(lsda) == 16 and lsda == t.read(target["lsda"], len(lsda)), "LSDA")
    return dict(target=target, object_fde=fde.hex(), target_fde=tf.hex(), object_cie=cie.hex(),
                target_cie=tc.hex(), lsda=lsda.hex(), personality_slot=slot, personality=t.relative[slot])


def inspect(out, t, node, source, threshold):
    d.CMD = CMD + (" -Cllvm-args=-inline-cold-callsite-threshold=60" if threshold else "")
    print(d.CMD, flush=True)
    root, paths = d.build(out, source)
    require(root.body == (BASE/"body.bin").read_bytes(), "root bytes changed")
    row = h.match(node, START, root)
    require(row and row["consistent"], "root mismatch")
    require([int(r.get("slot", r["node"]), 16) for r in row["bindings"]] == d.DEST,
            "root operands")
    require(all(t.relative[k] == v for k, v in d.SLOTS.items()), "GOT")
    row["frame"] = d.unwind(t, root)
    for r in row["bindings"]:
        if "literal" in r:
            r["symbol"] = "BLAKE3 IV"
    rel, = [r for r in root.fields if r["offset"] == CALL]
    require((rel["kind"], rel["addend"], rel["value"], rel["symbol"]) == (4, -4, 0, ""),
            "expected PLT32 against a local section")
    own, = [path for path in paths if path.read_bytes() == root.obj.data]
    drop, = [f for f in h.functions([own], "drop_in_place") if f.index == rel["section"]]
    require("std..io..error..Error" in drop.name, "I/O drop")
    binding = linked(out, root, drop)
    print("root", row["comparison"], "local section", drop.index, "linked", binding)
    native = t.body(ERROR)
    match = h.match(node, ERROR, drop)
    if not threshold:
        require(not match and len(drop.body) == 173, "expected short called drop")
        other, = [f for path in paths if path != own for f in h.functions([path], drop.name)
                  if f.name == drop.name]
        require(h.match(node, ERROR, other), "expected uncalled matching definition")
        print("rejected called", len(drop.body), "uncalled", len(other.body))
        return dict(link=binding, called_sha256=sha(drop.body), uncalled_sha256=sha(other.body))
    require(match and match["consistent"] and len(native) == 209, "called drop")
    table = {f.name: f for f in h.functions(paths, "", strict=False)}
    helpers = {}
    for edge in row["bindings"]:
        va = int(edge["node"], 16)
        if va in (0x41444a0, 0x41c6110, 0x160bee0, 0x160b3a0, 0x160bcd0):
            f = table[edge["symbol"]]
            result = h.match(node, va, f)
            helpers[hex(va)] = dict(source=len(f.body), target=len(t.body(va)),
                                    source_sha256=sha(f.body), target_sha256=sha(t.body(va)),
                                    comparison=result and result["comparison"])
            print(hex(va), len(f.body), len(t.body(va)), helpers[hex(va)]["comparison"])
    require(len(helpers) == 5, "root helper coverage")
    row["helpers"] = helpers
    match["frame"] = frame(t, drop)
    expect = {0x6b: 0x64df4a0, 0x86: 0x64df4a0, 0xb5: 0x64df4a0,
              0xc5: 0x64df4a0, 0xcd: 0x63f0a50}
    require([r["offset"] for r in drop.fields] == list(expect), "drop fields")
    require([r["symbol"] for r in drop.fields] == ["_rjem_sdallocx"]*4 + ["_Unwind_Resume"],
            "allocator and unwind")
    for va, fn, fields in [(START, root, dict(zip([r["offset"] for r in root.fields],
                                                d.DEST, strict=True))), (ERROR, drop, expect)]:
        def edges(b):
            return {off: dest for off, (_, dest) in
                    operands(t.disassemble(va, b), va, va+len(b)).items()}
        data = t.body(va)
        require(edges(data) == fields, "target fields")
        for off in fields:
            altered = bytearray(data)
            altered[off] ^= 1
            require(h.byte_progress.compare(fn.body, altered, fn.relocations)["relocation_qualified"]
                    and edges(altered) != fields, "masked displacement change")
        for b in [data[:-1], data+b"\xcc"]:
            try:
                h.byte_progress.compare(fn.body, b, fn.relocations)
            except ValueError as exc:
                require("Unequal/empty comparison extent" in str(exc), "wrong extent rejection")
            else:
                raise ValueError("accepted bad extent")
    for off in [0, 0x40, 0x8d]:
        altered = bytearray(native)
        altered[off] ^= 1
        require(not h.byte_progress.compare(drop.body, altered, drop.relocations)["relocation_qualified"],
                "drop instruction mutation")
    print("called", match["comparison"], "CFI and LSDA 28 + 16 OK")
    print("rejected 18 field mutations, truncation and extension of each, three drop edits")
    return dict(root=row, drop=match, link=binding, section=drop.index), drop.body


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--record", action="store_true")
    args = ap.parse_args()
    out = args.out.resolve()
    require(Path("work").resolve() in out.parents, "scratch under work/")
    if not out.exists():
        (out/"src").mkdir(parents=True)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(d.BASE/name, out/name)
    for name in ("Cargo.toml", "Cargo.lock"):
        require((out/name).read_bytes() == (d.BASE/name).read_bytes(), name)
    source = (BASE/"digest.rs").read_bytes()
    print("RE-009 #3923 node #115", SHA, "digest.rs", sha(source))
    t, node = Target(), h.Node()
    result, body = inspect(out, t, node, source, True)
    require((result, body) == inspect(out, t, node, source, True), "repeat drift")
    control = inspect(out, t, node, source, False)
    record = h.dump(dict(target_sha256=SHA, source_sha256=sha(source), comparison=result, control=control))
    for filename, data in [("records.json", record), ("drop.bin", body)]:
        if args.record:
            (HERE/filename).write_bytes(data)
        require((HERE/filename).read_bytes() == data, filename)
        print(filename, sha(data))


if __name__ == "__main__":
    main()
