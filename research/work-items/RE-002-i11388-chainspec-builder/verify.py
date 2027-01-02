"""RE-002 #11388: rebuild the reth-chainspec fork's ChainSpecBuilder::build at 0x5bccf90 and compare it to node #115.

  verify.py            rebuild the probe three times, compare, and require the committed records and body
  verify.py --write    rebuild and rewrite records.json and bodies.bin

Static only. The node #115 ELF is parsed as data. The probe is compiled offline from the
committed harness and its lockfile, and it is never executed.
"""
import argparse
import glob
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

UNWIND = runpy.run_path(str(ITEMS / "RE-005-node115-serialization-unwind-wave1/verify.py"))
MAPPED = runpy.run_path(str(ITEMS / "RE-005-node115-serialization-mapped-inventory/verify.py"))
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUSTC = "rustc 1.95.0 (59807616e 2026-04-14)"
START, SIZE = 0x5BCCF90, 2645
HOST = "ChainSpecBuilder$GT$5build"
PRIMARY, REPEAT, CONTROL = 16, 8, 4
BODIES, RECORDS = HERE / "bodies.bin", HERE / "records.json"
SPEC_PATH = "z_forks/reth-chainspec/src/spec.rs"
check = bp.require

# Named probe symbol (substring) -> (relocation kind, #115 destination, GOT slot value).
# Kind 4 is PLT32 (direct E8 call), 9 is GOTPCREL (FF 15 call or 8B 2D load).
# A GOT slot value is a RELATIVE target address or the GLOB_DAT import name.
CODE_EDGES = [
    ("memcmp", 9, 0x64DFB50, "memcmp"),
    ("memcpy", 9, 0x64DF508, "memcpy"),
    ("memset", 9, 0x64DF750, "memset"),
    ("chainspec_make_genesis_header", 9, 0x64EC230, 0x5BCD9F0),
    ("_rjem_sdallocx", 9, 0x64DF4A0, 0x635DE30),
    ("expect_failed", 9, 0x64DF770, 0x1680BD0),
    ("panic_in_cleanup", 9, 0x64DF4C0, 0x1680CAB),
    ("SealedHeader9seal_slow", 4, 0x5BD43F0, None),
    ("drop_in_place$LT$probe..model..types..Genesis$GT$", 4, 0x5BCE4D0, None),
    ("drop_in_place$LT$probe..model..types..ChainHardforks$GT$", 4, 0x5BCE700, None),
    ("Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", 4, 0x5BCF6E0, None),
    ("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", 4, 0x5BD2F30, None),
    ("_Unwind_Resume", 4, 0x63F0A50, None),
]
# PC32 data references (kind 2): #115 destination -> (check, argument, meaning).
DATA_EDGES = {
    0x45A5AF: ("bytes", 5, "hardfork name Paris"),
    0x452990: ("bytes", 16, "Option<Genesis> None niche, 128-bit 2"),
    0x457D80: ("bytes", 16, "empty ommers hash, low half"),
    0x457D90: ("bytes", 16, "empty ommers hash, high half"),
    0x457C40: ("bytes", 16, "empty trie root, low half"),
    0x457C50: ("bytes", 16, "empty trie root, high half"),
    0x940A8C: ("bytes", 23, "expect message"),
    0x940AA3: ("bytes", 21, "expect message"),
    0x64BE3F8: ("location", (1220, 36), "genesis expect Location"),
    0x64BE410: ("location", (1222, 31), "chain expect Location"),
    0x64BE428: ("vtable", 5, "bytes static vtable"),
}
# Helpers the host calls. Other packets register them; these are consistency checks only.
HELPERS = [
    ("drop_in_place$LT$probe..model..types..Genesis$GT$", 0x5BCE4D0),
    ("drop_in_place$LT$probe..model..types..ChainHardforks$GT$", 0x5BCE700),
    ("Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", 0x5BCF6E0),
    ("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop", 0x5BD2F30),
    ("SealedHeader9seal_slow", 0x5BD43F0),
]


def build(units, out):
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--frozen", "--bin", "probe", "--target-dir", out,
           "--config", f"profile.release.codegen-units={units}", "--", "-Csave-temps"]
    subprocess.run(cmd, cwd=HERE / "harness", check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    files = [Path(p) for p in sorted(glob.glob(f"{out}/release/deps/probe-*.probe.*-cgu.*.rcgu.o"))]
    check(1 <= len(files) <= units, "probe codegen units")
    return UNWIND["obj_functions"](files)


def symbol(obj, sym):
    name, stype, shndx, _, _ = obj.syms[sym]
    return obj.section_name(shndx) if stype == 3 else name


def function(functions, needle, callees_of=None):
    rows = [f for f in functions if needle in f[2]]
    if callees_of is not None:
        # several instances of a generic can exist; take the one the host's relocation names
        rows = [f for f in rows if f[2] in callees_of[1]]
    (obj, idx, name), = rows
    rel = [dict(offset=o, kind=k, addend=a, symbol=symbol(obj, s)) for o, k, a, s in obj.rel[idx]]
    return obj, idx, name, obj.section(idx), rel


def glob_dat(data):
    """GOT slot -> imported symbol name for R_X86_64_GLOB_DAT dynamic relocations."""
    import io
    elf = ELFFile(io.BytesIO(data))
    rela, dynsym = elf.get_section_by_name(".rela.dyn"), elf.get_section_by_name(".dynsym")
    return {r["r_offset"]: dynsym.get_symbol(r["r_info_sym"]).name
            for r in rela.iter_relocations() if r["r_info_type"] == 6}


def probe_bytes(obj, sym, addend, n):
    """n bytes at the place a PC32 field with this symbol and addend refers to (addend -4 means +0)."""
    _, stype, shndx, value, _ = obj.syms[sym]
    off = (0 if stype == 3 else value) + addend + 4
    return obj, shndx, off, obj.section(shndx)[off:off + n]


def probe_location(obj, shndx, off):
    data = obj.section(shndx)
    (_, kind, add, sym), = [r for r in obj.rel[shndx] if r[0] == off]
    check(kind == 1, "Location path pointer")
    n, line, col = struct.unpack_from("<QII", data, off + 8)
    _, stype, pshndx, value, _ = obj.syms[sym]
    p = (0 if stype == 3 else value) + add
    return obj.section(pshndx)[p:p + n].decode(), line, col


def bindings(image, data, code, obj, rel):
    gd = glob_dat(data)
    rows, seen = [], set()
    for (off, kind, add, sym), r in zip(obj.rel_list, rel):
        dest = START + off + 4 + struct.unpack_from("<i", code, off)[0]
        row = dict(offset=off, kind=kind, symbol=r["symbol"], destination=hex(dest))
        named = [e for e in CODE_EDGES if e[0] in r["symbol"]]
        if named:
            (needle, ekind, expected, slot), = named
            check(kind == ekind and dest == expected and add == -4, f"destination at +{off}")
            if kind == 4:
                check(code[off - 1] == 0xE8, "direct call opcode")
            else:
                check(code[off - 2:off] in (b"\xff\x15", b"\x8b\x2d") and image.within(dest, ".got"), "GOT operand")
                got = image.relative.get(dest, gd.get(dest))
                check(got == slot, f"GOT slot value at +{off}")
                row["slot_value"] = hex(slot) if isinstance(slot, int) else slot
            seen.add(needle)
        else:
            check(kind == 2 and dest in DATA_EDGES, f"data reference at +{off}")
            what, arg, meaning = DATA_EDGES[dest]
            row["meaning"] = meaning
            if what == "bytes":
                _, _, _, mine = probe_bytes(obj, sym, add, arg)
                theirs = image.data[image.offset(dest):image.offset(dest) + arg]
                check(mine == theirs, f"data bytes at +{off}")
                row["data"] = theirs.hex()
            elif what == "location":
                check(code[off - 3:off] == b"\x48\x8d\x15" and image.within(dest, ".data.rel.ro"), "Location lea")
                n, line, col = struct.unpack_from("<QII", image.data, image.offset(dest) + 8)
                p = image.offset(image.relative[dest])
                path = image.data[p:p + n].decode()
                check((path, line, col) == (SPEC_PATH,) + arg, "Location literal")
                ppath, pline, pcol = probe_location(*probe_bytes(obj, sym, add, 0)[:3])
                check(ppath.endswith(SPEC_PATH) and (pline, pcol) == arg, "probe Location")
                row.update(file=path, line=line, column=col)
            else:
                check(image.within(dest, ".data.rel.ro"), "vtable section")
                slots = [image.relative.get(dest + 8 * i) for i in range(arg)]
                check(all(slots) and slots[0] == 0x5BCE790, "vtable RELATIVE slots")
                _, shndx, poff, _ = probe_bytes(obj, sym, add, 0)
                mine = sorted((o - poff, symbol(obj, s)) for o, k, a, s in obj.rel[shndx]
                              if poff <= o < poff + 8 * arg and k == 1)
                check([o for o, _ in mine] == [8 * i for i in range(arg)], "probe vtable relocations")
                check("static_clone" in mine[0][1], "probe vtable clone entry")
                row["slots"] = [hex(s) for s in slots]
            seen.add(dest)
        rows.append(row)
    check(seen == {e[0] for e in CODE_EDGES} | set(DATA_EDGES), "every edge seen")
    return rows


def object_frame(obj, idx):
    """CIE, FDE program and LSDA of one probe function (same parsing as the RE-002 receipt-assembler packet)."""
    eh, = [i for i in range(len(obj.sh)) if obj.section_name(i) == ".eh_frame"]
    data, rels = obj.section(eh), {r[0]: r for r in obj.rel[eh]}
    pos, cies, found = 0, {}, []
    while pos < len(data):
        length = struct.unpack_from("<I", data, pos)[0]
        if length == 0:
            break
        end = pos + 4 + length
        cid = struct.unpack_from("<I", data, pos + 4)[0]
        if cid == 0:
            cies[pos] = end
        else:
            _, kind, add, sym = rels[pos + 8]
            _, stype, shndx, value, _ = obj.syms[sym]
            if shndx == idx:
                check(kind == 2 and add + (0 if stype == 3 else value) == 0, "FDE starts at function")
                found.append((pos, end, pos + 4 - cid))
        pos = end
    (pos, end, cie_pos), = found
    cie = data[cie_pos:cies[cie_pos]]
    check(UNWIND["cie_augmentation"](cie) == "zPLR", "CIE augmentation")
    _, kind, add, sym = rels[cie_pos + UNWIND["PERSONALITY_OFF"]]
    check((kind, add, obj.syms[sym][0]) == (2, 0, "DW.ref.rust_eh_personality"), "personality reloc")
    _, kind, add, sym = rels[pos + UNWIND["LSDA_OFF"]]
    _, stype, shndx, value, _ = obj.syms[sym]
    check(kind == 2 and add + (0 if stype == 3 else value) == 0, "LSDA reloc")
    check(obj.section_name(shndx).startswith(".gcc_except_table.") and not obj.rel.get(shndx), "LSDA section")
    raw = obj.section(shndx)
    lsda = UNWIND["parse_lsda"](raw, 0)
    pad = raw[len(lsda):]
    check(len(pad) < 8 and not any(pad), "LSDA padding")
    return dict(aug="zPLR", fde_range=UNWIND["i32"](data, pos + 12), last_in_object=end == len(data),
                cie=cie.hex(), program=data[pos + UNWIND["LSDA_OFF"] + 4:end].hex(), lsda=lsda.hex())


def masked_cie(cie):
    off = UNWIND["PERSONALITY_OFF"]
    if len(cie) < off + 4:
        raise ValueError("truncated CIE")
    return cie[:off] + bytes(4) + cie[off + 4:]


def unwind(obj, idx, tgt, va):
    f = object_frame(obj, idx)
    t = UNWIND["target_record"](tgt, va)
    check(tgt.table[va] == tgt.fdes[va]["fde"], "unwind header entry")
    same = dict(range=f["fde_range"] == t["range"], aug=f["aug"] == t["aug"] == "zPLR",
                cie=masked_cie(bytes.fromhex(f["cie"])) == masked_cie(t["cie"])
                and t["personality_slot"] == UNWIND["PERSONALITY_SLOT"], program=UNWIND["linked_program"](f) == t["program"],
                lsda=f["lsda"] is not None and bytes.fromhex(f["lsda"]) == t["lsda"])
    check(all(same.values()), f"unwind record {same}")
    return dict(fde_range=t["range"], aug=t["aug"], cie=t["cie"].hex(), program=t["program"].hex(),
                lsda=t["lsda"].hex(), personality_slot=hex(t["personality_slot"]))


def host(functions):
    obj, idx, name, source, rel = function(functions, HOST)
    obj.rel_list = obj.rel[idx]
    return obj, idx, name, source, rel


def helpers(functions, tgt, obj, rel):
    """Compare the probe callees the host's own relocations name with the #115 callees."""
    out = []
    for needle, va in HELPERS:
        names = {r["symbol"].removeprefix(".text.") for r in rel if needle in r["symbol"]}
        _, _, name, body, hrel = function(functions, needle, (obj, names))
        size = tgt.fdes[va]["range"]
        row = dict(start=hex(va), target_bytes=size, probe_bytes=len(body))
        if len(body) == size:
            c = bp.compare(body, tgt.body(va, size), hrel)
            row.update(raw_equal=c["raw_equal_bytes"], relocation_qualified=c["relocation_qualified"])
        out.append(row)
    return out


def run():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(len(data) == 105896032 and bp.digest(data) == SHA, "node #115")
    check(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == RUSTC, "compiler")
    tgt, image = UNWIND["Target"](data), MAPPED["_load_ownership"]().Image(data)
    check(tgt.fdes[START]["range"] == SIZE, "#115 FDE extent")
    target = tgt.body(START, SIZE)
    with tempfile.TemporaryDirectory() as out:
        main = build(PRIMARY, f"{out}/a")
        obj, idx, name, source, rel = host(main)
        comparison = bp.compare(source, target, rel)
        check(comparison["relocation_qualified"], "non-relocation difference")
        check(all(source[r["offset"]:r["offset"] + 4] == bytes(4) for r in rel), "unplaced fields")
        edges = bindings(image, data, target, obj, rel)
        frame = unwind(obj, idx, tgt, START)
        helper_rows = helpers(main, tgt, obj, rel)
        repeat = host(build(REPEAT, f"{out}/b"))[3]
        check(repeat == source, f"{REPEAT}-unit rebuild differs")
        control = build(CONTROL, f"{out}/c")
        ctl = host(control)
        check(len(ctl[3]) != SIZE, "control unexpectedly kept the #115 size")
        vec_drop = CODE_EDGES[10][0]
        check(any(vec_drop in r["symbol"] for r in rel) and not any(vec_drop in r["symbol"] for r in ctl[4]),
              "control must keep the hardforks drop glue out of line")
    mutations = {}
    flipped = bytearray(source)
    flipped[0x100] ^= 1
    mutations["bit flip at +256"] = bp.compare(bytes(flipped), target, rel)["relocation_qualified"]
    mutations["target shifted one byte"] = bp.compare(source, tgt.body(START + 1, SIZE), rel)["relocation_qualified"]
    mutations["first relocation field unmasked"] = bp.compare(source, target, rel[1:])["relocation_qualified"]
    check(not any(mutations.values()), "mutation control matched")
    record = dict(
        target_sha256=SHA, compiler=RUSTC, start=START, end=START + SIZE, function=name,
        codegen_units=PRIMARY, source_offset=0, bytes=SIZE, source_body_sha256=bp.digest(source),
        target_body_sha256=bp.digest(target), relocations=rel, bindings=edges, comparison=comparison,
        unwind=frame, repeat=dict(codegen_units=REPEAT, identical=True),
        control=dict(codegen_units=CONTROL, size=len(ctl[3]), hardforks_drop_outlined=True),
        mutations=mutations, helpers=helper_rows,
    )
    return dict(records=[record]), source


def report(doc):
    r = doc["records"][0]
    c = r["comparison"]
    print(f"Linux x86-64 node #115 {SHA}")
    print(r["compiler"])
    print(f"{r['start']:#x}..{r['end']:#x} {r['function']} cgu={r['codegen_units']}")
    print(f"bytes {c['bytes']} raw-equal {c['raw_equal_bytes']} relocation fields {len(r['relocations'])} "
          f"qualified {c['relocation_qualified']} source {r['source_body_sha256']} target {r['target_body_sha256']}")
    for b in r["bindings"]:
        extra = (f" -> {b['slot_value']}" if "slot_value" in b else
                 f" {b['file']}:{b['line']}:{b['column']}" if "file" in b else
                 f" {b['meaning']}" if "meaning" in b else "")
        print(f"  +{b['offset']} kind {b['kind']} {b['destination']}{extra}")
    u = r["unwind"]
    print(f"unwind {u['aug']} range {u['fde_range']} program {len(u['program']) // 2} B lsda {len(u['lsda']) // 2} B "
          f"personality {u['personality_slot']}: CIE, program and LSDA equal")
    print(f"repeat cgu={r['repeat']['codegen_units']} identical {r['repeat']['identical']}")
    print(f"control cgu={r['control']['codegen_units']} size {r['control']['size']} (hardforks drop glue stays out of line)")
    for k, v in r["mutations"].items():
        print(f"mutation {k}: qualified {v}")
    for h in r["helpers"]:
        print(f"helper {h['start']} target {h['target_bytes']} B probe {h['probe_bytes']} B "
              f"raw-equal {h.get('raw_equal', '-')} qualified {h.get('relocation_qualified', '-')}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    doc, body = run()
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if args.write:
        RECORDS.write_text(text)
        BODIES.write_bytes(body)
    else:
        check(RECORDS.read_text() == text, "records.json differs from the rebuild")
        check(BODIES.read_bytes() == body, "bodies.bin differs from the rebuild")
    report(doc)


if __name__ == "__main__":
    main()
