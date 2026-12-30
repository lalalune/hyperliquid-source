"""RE-010 #3919. Collect outcome projections into a Vec, static node #115."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from importlib.util import module_from_spec, spec_from_file_location

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = spec_from_file_location("outcome", HERE.parent / "RE-010-i3919-exchange-outcome-fold/census.py")
outcome = module_from_spec(spec)
spec.loader.exec_module(outcome)
c = outcome.c
require = c.require
WINDOW_PREFIX = "node115-i3919-outcome-vec-"
START, END = 0x2360b40, 0x2360daa
FIELDS = (
    (48, 4, "8try_fold", 0x294df30),
    (155, 9, "_rjem_malloc", 0x64df480),
    (368, 4, "8try_fold", 0x294df30),
    (468, 4, "reserve21do_reserve_and_handle", 0x231e050),
    (537, 9, "raw_vec12handle_error", 0x64df498),
    (561, 9, "_rjem_sdallocx", 0x64df4a0),
    (569, 4, "_Unwind_Resume", 0x63f0a50),
    (591, 9, "_rjem_sdallocx", 0x64df4a0),
    (606, 4, "drop_in_place$LT$alloc..vec..Vec", 0x2300d30),
    (614, 4, "_Unwind_Resume", 0x63f0a50),
)


def build(directory, probe):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "4", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", probe / "Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", directory, "--", "-Csave-temps"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    functions = {}
    for path in sorted((directory / "release/deps").glob("exch.exch.*rcgu.o")):
        with path.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if not ("8try_fold" in sym.name or "12collect_rows" in sym.name
                        or "drop_in_place" in sym.name and "exch..Value" in sym.name):
                    continue
                idx = sym["st_shndx"]
                sec = elf.get_section(idx)
                require(sym["st_size"] == sec.data_size and sym["st_value"] == 0, "body extent")
                ops = []
                for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                    ref = table.get_symbol(r["r_info_sym"])
                    if ref["st_info"]["type"] == "STT_SECTION":
                        ref, = [s for s in table.iter_symbols() if s["st_shndx"] == ref["st_shndx"]
                                and s["st_info"]["type"] == "STT_FUNC" and s["st_value"] == 0]
                    ops.append((r["r_offset"], r["r_info_type"], r["r_addend"], ref.name))
                functions[sym.name] = sec.data(), ops
                if "12collect_rows" not in sym.name:
                    continue
                name = sym.name
                lsda = elf.get_section_by_name(".gcc_except_table." + name)
                refs = {table.get_symbol(r["r_info_sym"])["st_shndx"]: r["r_offset"]
                        for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                        if r["r_info_type"] == 2 and not r["r_addend"]}
                at = refs[idx] - 8
                require(refs[elf.get_section_index(lsda.name)] == at + 17, "LSDA PC32")
                eh = elf.get_section_by_name(".eh_frame").data()
                fde = c.frame(eh, at, sec.data_size)
                pos = at + 4 - struct.unpack_from("<I", fde, 4)[0]
                cie = eh[pos:pos+32]
                slot = "DW.ref.rust_eh_personality"
                require(refs[elf.get_section_index(".data." + slot)] == pos + 19, "CIE PC32")
                entry, = elf.get_section_by_name(".rela.data." + slot).iter_relocations()
                require((entry["r_offset"], entry["r_info_type"], entry["r_addend"]) == (0, 1, 0)
                        and table.get_symbol(entry["r_info_sym"]).name == "rust_eh_personality", "personality")
                frames = cie, fde, lsda.data()
    return name, functions, frames


def check(im, start, end, fields, sym, functions):
    c.START, c.END, c.FIELDS = start, end, fields
    body, ops = functions[sym]
    require(im.exact_fde(start) == (start, end), "target extent")
    pos = im.offset(start)
    target = im.blob[pos:pos+len(body)]
    masks = c.validate(body, ops, target)
    rejected = c.controls(body, ops, target)
    metrics = c.compare(body, target, masks)
    print(hex(start), len(body), "raw", metrics["raw_equal_bytes"], "outside",
          metrics["equal_non_relocation_bytes"], "placed", len(body), rejected)
    return dict(start=start, end=end, symbol=sym, source_offset=0, source_body_sha256=c.digest(body),
                target_body_sha256=c.digest(target), target_hex=target.hex(), comparison=metrics,
                relocations=masks, operands=ops, destinations=fields, rejected=rejected)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    chain = outcome.callers(im)
    base, text = im.text_bytes()
    calls = []
    for op in (b"\xe8", b"\xe9"):
        i = text.find(op)
        while 0 <= i <= len(text)-5:
            if base + i + 5 + struct.unpack_from("<i", text, i+1)[0] == START:
                calls.append((op, base+i))
            i = text.find(op, i+1)
    require(calls == [(b"\xe8", 0x2cfb62a)], "Vec caller")
    slots = {v: im.relative()[v] for v in (0x64df480, 0x64df498, 0x64df4a0, 0x64efa28)}
    require(slots == {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
                      0x64efa28: 0x5cad7b0}, "relative slots")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        root = Path(tmp)
        built = build(root/"a", HERE/"probe")
        require(built == build(root/"b", HERE/"probe"), "two builds")
        name, functions, (cie, fde, lsda) = built
        probe = root / "probe"
        shutil.copytree(HERE/"probe", probe)
        shared = probe / "base/src/lib.rs"
        shared.write_text(shared.read_text(encoding="utf-8").replace("../../../../", str(HERE.parent)+"/"), encoding="utf-8")
        source = probe / "exch/src/lib.rs"
        source.write_text(source.read_text(encoding="utf-8").replace("Vec::with_capacity(4)", "Vec::with_capacity(5)"), encoding="utf-8")
        n, altered, _ = build(root/"five", probe)
        wrong, bad_ops = altered[n]
    body, ops = functions[name]
    require(ops[0] == (48, 4, -4, ops[2][3]), "same fold")
    fold = check(im, outcome.START, outcome.END, c.FIELDS, ops[0][3], functions)
    drop = check(im, 0x2300d30, 0x2300dac, ((32, 9, "_rjem_sdallocx", 0x64df4a0),
                 (110, 9, "_rjem_sdallocx", 0x64df4a0)), ops[8][3], functions)
    row = check(im, START, END, FIELDS, name, functions)
    diff = [i for i, (a, b) in enumerate(zip(body, wrong)) if a != b]
    print("two builds agree, capacity five", len(wrong), diff[:16])
    require(len(body) == len(wrong) and diff == [149, 196, 531] and bad_ops == ops
            and [(body[i], wrong[i]) for i in diff] == [(160, 200), (4, 5), (160, 200)], "capacity control")
    rows = c.eh_frame_records(im.blob)[1]
    addresses, = [r for r in rows if r["start"] == START]
    linked = c.frame(im.blob, im.offset(addresses["fde"]), len(body))
    a, b = c.place_unwind(cie, fde, addresses, 0x64efa28)
    pos = im.offset(addresses["cie"])
    require(im.blob[pos:pos+len(a)] == a and b[4:] == linked[4:] + bytes(4), "CIE or FDE")
    pos = im.offset(addresses["lsda"])
    table = c.decode(lsda)
    require(table == c.decode(im.blob[pos:pos+64]) and table[1][1:4] == [
        [352, 20, 597, 0], [443, 29, 573, 0], [525, 16, 543, 0]], "cleanup")
    copies = []
    for other in rows:
        if other["end"] - other["start"] == len(body):
            at = im.offset(other["start"])
            if c.compare(body, im.blob[at:at+len(body)], row["relocations"])["equal_non_relocation_bytes"] == 578:
                copies.append(other["start"])
    print("masked FDEs", [hex(x) for x in copies], "FDE", len(b), "vs", len(linked), "LSDA", table[0])
    require(copies == [START], "masked copies")
    row.update(xrefs=chain, slots=slots, reserve=im.exact_fde(0x231e050), copies=copies,
               frames=dict(addresses=addresses, cie=cie.hex(), placed_cie=a.hex(), fde=fde.hex(),
                           placed=b.hex(), target=linked.hex(), table=table),
               negative=dict(source_hex=wrong.hex(), operands=bad_ops, differences=diff))
    for control in (fold, drop):
        control["source_hex"] = functions[control["symbol"]][0].hex()
    doc = dict(target_sha256=c.TARGET, records=[row], controls=[fold, drop])
    raw = (json.dumps(doc, indent=2)+"\n").encode()
    for filename, data in [("census.json", raw), ("bodies.bin", body)]:
        if args.save:
            (HERE / filename).write_bytes(data)
        require((HERE / filename).read_bytes() == data, filename)


def build_delta(records, bodies_sha, census_sha):
    c.HERE, c.WINDOW_PREFIX, c.START, c.END = HERE, WINDOW_PREFIX, START, END
    delta = c.build_delta(records, bodies_sha, census_sha)
    window, = delta["windows"]
    window.update(id=WINDOW_PREFIX + "2360b40", dependency="rust-alloc",
                  label="Vec collection of projected outcome settlement rows",
                  source_kind="Independent Rust 1.95.0 Vec collector and GenericShunt projection",
                  boundary_basis="Complete #115 FDE, direct call from 0x2cfb5e0 and complete STT_FUNC")
    return delta


if __name__ == "__main__":
    main()
