"""RE-002 #11388: rebuild the reth-rpc-eth-types receipt assembler at 0x171f7e0 and compare it to node #115.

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

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

UNWIND = runpy.run_path(str(ITEMS / "RE-005-node115-serialization-unwind-wave1/verify.py"))
MAPPED = runpy.run_path(str(ITEMS / "RE-005-node115-serialization-mapped-inventory/verify.py"))
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUSTC = "rustc 1.95.0 (59807616e 2026-04-14)"
START, SIZE = 0x171F7E0, 848
DROP_RECEIPT = 0x171AF90
LOCATION = (0x640EB38, "z_forks/reth-rpc-eth-types/src/utils.rs", 19, 13)
PRIMARY, REPEAT, CONTROL = 4, 16, 2
BODIES, RECORDS = HERE / "bodies.bin", HERE / "records.json"
check = bp.require

# Probe symbol (substring) -> (relocation kind, #115 destination, RELATIVE value of a GOT slot or None).
# Kind 4 is PLT32 (direct E8 call), 9 is GOTPCREL (FF 15 call or 8B 2D load), 2 is PC32 (LEA).
EDGES = [
    ("6signer7recover", 4, 0x1756B90, None),
    ("5model5build", 4, 0x16C1830, None),
    ("drop_in_place$LT$probe..model..Receipt$GT$", 4, DROP_RECEIPT, None),
    ("drop_in_place$LT$probe..model..Log$GT$", 4, 0x171A250, None),
    ("_Unwind_Resume", 4, 0x63F0A50, None),
    ("From$LT$ext..EthErr$GT$$GT$4from", 9, 0x64E2238, 0x5BDBF30),
    ("_rjem_sdallocx", 9, 0x64DF4A0, 0x635DE30),
    ("panic_const_add_overflow", 9, 0x64DF520, 0x1681DA0),
    ("panic_in_cleanup", 9, 0x64DF4C0, 0x1680CAB),
    (".data.rel.ro..L", 2, LOCATION[0], None),
]


def build(units, out):
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--frozen", "--bin", "probe", "--target-dir", out,
           "--config", f"profile.release.codegen-units={units}", "--", "-Csave-temps"]
    subprocess.run(cmd, cwd=HERE / "harness", check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    files = [Path(p) for p in sorted(glob.glob(f"{out}/release/deps/probe-*.probe.*-cgu.*.rcgu.o"))]
    check(1 <= len(files) <= units, "probe codegen units")
    return UNWIND["obj_functions"](files)


def split_cgu(functions):
    """True when the host and signer recovery come from different codegen-unit objects."""
    (host,), (rec,) = ([f[0] for f in functions if k in f[2]] for k in ("5model8assemble", "6signer7recover"))
    return host is not rec


def symbol(obj, sym):
    name, stype, shndx, _, _ = obj.syms[sym]
    return obj.section_name(shndx) if stype == 3 else name


def function(functions, needle):
    (obj, idx, name), = [f for f in functions if needle in f[2]]
    rel = [dict(offset=o, kind=k, addend=a, symbol=symbol(obj, s)) for o, k, a, s in obj.rel[idx]]
    return obj, idx, name, obj.section(idx), rel


def bindings(image, code, rel):
    rows = []
    for r in rel:
        check(r["addend"] == -4, "relocation addend")
        (edge,) = [e for e in EDGES if e[0] in r["symbol"]]
        _, kind, expected, slot_value = edge
        off = r["offset"]
        dest = START + off + 4 + struct.unpack_from("<i", code, off)[0]
        check(r["kind"] == kind and dest == expected, f"destination at +{off}")
        row = dict(offset=off, kind=kind, symbol=r["symbol"], destination=hex(dest))
        if kind == 4:
            check(code[off - 1] == 0xE8, "direct call opcode")
        elif kind == 9:
            check(code[off - 2:off] in (b"\xff\x15", b"\x8b\x2d") and image.within(dest, ".got"), "GOT operand")
            check(image.relative[dest] == slot_value, "GOT slot value")
            row["slot_value"] = hex(slot_value)
        else:
            check(code[off - 3:off] == b"\x48\x8d\x3d" and image.within(dest, ".data.rel.ro"), "Location lea")
            n, line, col = struct.unpack_from("<QII", image.data, image.offset(dest) + 8)
            p = image.offset(image.relative[dest])
            check((image.data[p:p + n].decode(), line, col) == LOCATION[1:], "Location literal")
            row.update(file=LOCATION[1], line=line, column=col)
        rows.append(row)
    check({e[0] for e in EDGES} == {e[0] for e in EDGES for r in rows if e[0] in r["symbol"]}, "every edge seen")
    return rows


def object_frame(obj, idx):
    """CIE, FDE program and LSDA of one probe function. Same parsing as the RE-005
    extract_frame, except the LSDA section may carry up to seven zero pad bytes (here four)."""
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
    """The personality pointer at +19 is a PC32 field in the object; compare the rest."""
    off = UNWIND["PERSONALITY_OFF"]
    if len(cie) < off + 4:
        raise ValueError('truncated CIE')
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


def run():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(len(data) == 105896032 and bp.digest(data) == SHA, "node #115")
    check(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == RUSTC, "compiler")
    tgt, image = UNWIND["Target"](data), MAPPED["_load_ownership"]().Image(data)
    check(tgt.fdes[START]["range"] == SIZE, "#115 FDE extent")
    target = tgt.body(START, SIZE)
    with tempfile.TemporaryDirectory() as out:
        main = build(PRIMARY, f"{out}/a")
        obj, idx, name, source, rel = function(main, "5model8assemble")
        check(split_cgu(main), "recover must sit in another codegen unit")
        comparison = bp.compare(source, target, rel)
        check(comparison["relocation_qualified"], "non-relocation difference")
        check(all(source[r["offset"]:r["offset"] + 4] == bytes(4) for r in rel), "unplaced fields")
        edges = bindings(image, target, rel)
        frame = unwind(obj, idx, tgt, START)
        # Helper consistency only: the drop glue is already registered by another packet.
        _, _, _, drop, drop_rel = function(main, "drop_in_place$LT$probe..model..Receipt$GT$")
        drop_size = tgt.fdes[DROP_RECEIPT]["range"]
        drop_cmp = bp.compare(drop, tgt.body(DROP_RECEIPT, drop_size), drop_rel)
        check(drop_cmp["relocation_qualified"], "receipt drop glue")
        repeat = function(build(REPEAT, f"{out}/b"), "5model8assemble")[3]
        check(repeat == source, "16-unit rebuild differs")
        control = build(CONTROL, f"{out}/c")
        check(not split_cgu(control), "control places recover beside the host")
        ctl = function(control, "5model8assemble")
        ctl_cmp = bp.compare(ctl[3], target, ctl[4])
        check(not ctl_cmp["relocation_qualified"], "single-CGU control unexpectedly matched")
    mutations = {}
    flipped = bytearray(source)
    flipped[49] ^= 1
    mutations["bit flip at +49"] = bp.compare(bytes(flipped), target, rel)["relocation_qualified"]
    mutations["target shifted one byte"] = bp.compare(source, tgt.body(START + 1, SIZE), rel)["relocation_qualified"]
    mutations["first relocation field unmasked"] = bp.compare(source, target, rel[1:])["relocation_qualified"]
    check(not any(mutations.values()), "mutation control matched")
    record = dict(
        target_sha256=SHA, compiler=RUSTC, start=START, end=START + SIZE, function=name,
        codegen_units=PRIMARY, source_offset=0, bytes=SIZE, source_body_sha256=bp.digest(source),
        target_body_sha256=bp.digest(target), relocations=rel, bindings=edges, comparison=comparison,
        unwind=frame, repeat=dict(codegen_units=REPEAT, identical=True),
        control=dict(codegen_units=CONTROL, size=len(ctl[3]), comparison=ctl_cmp),
        mutations=mutations,
        helper=dict(start=hex(DROP_RECEIPT), bytes=drop_size, raw_equal=drop_cmp["raw_equal_bytes"],
                    relocation_qualified=True),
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
        extra = f" -> {b['slot_value']}" if "slot_value" in b else (
            f" {b['file']}:{b['line']}:{b['column']}" if "file" in b else "")
        print(f"  +{b['offset']} kind {b['kind']} {b['destination']}{extra}")
    u = r["unwind"]
    print(f"unwind {u['aug']} range {u['fde_range']} program {len(u['program']) // 2} B lsda {len(u['lsda']) // 2} B "
          f"personality {u['personality_slot']}: CIE, program and LSDA equal")
    print(f"repeat cgu={r['repeat']['codegen_units']} identical {r['repeat']['identical']}")
    ctl = r["control"]["comparison"]
    print(f"control cgu={r['control']['codegen_units']} size {r['control']['size']} qualified "
          f"{ctl['relocation_qualified']} differences {ctl['non_relocation_difference_offsets'][:8]}")
    for k, v in r["mutations"].items():
        print(f"mutation {k}: qualified {v}")
    h = r["helper"]
    print(f"helper {h['start']} {h['bytes']} B raw-equal {h['raw_equal']} qualified {h['relocation_qualified']}")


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
