"""Static #3922 converter replay, Linux x86-64 node #115. MIT."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "polls", HERE.parent / "RE-011-node115-evm-rpc-identity-batch-7/verify.py")
polls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(polls)
require, digest = polls.require, polls.digest
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, LSDA, TABLE = 0x1705060, 0x170517C, 0x197374, 0x47E2FC
OPTIONS = ["-enable-gvn-memdep=false", "-simplifycfg-sink-common=false"]
# Only the comparison consumes these addresses.
EDGES = {".rodata.convert": (2, TABLE), "convert_api": (9, 0x64E2238),
         "7message17h": (4, 0x174C930), "drop_in_place$LT$model..Error$GT$": (4, 0x17041E0),
         "_Unwind_Resume": (4, 0x63F0A50), "panic_in_cleanup": (9, 0x64DF4C0)}


def compile_object(source, options):
    cmd = ["rustc", "+1.95.0", "--crate-name=model", "--crate-type=lib", "--edition=2021",
           "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=1", "--emit=obj"]
    if options:
        cmd.extend(["-C", "llvm-args=" + " ".join(options)])
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(cmd + ["-"], cwd=tmp, input=source.encode(), check=True)
        return (Path(tmp) / "model.o").read_bytes()


def extract(obj):
    elf = polls.ELFFile(io.BytesIO(obj))
    body = elf.get_section_by_name(".text.convert").data()
    rels = [dict(offset=o, width=4, type=k, addend=a, symbol=s)
            for o, k, a, s in polls.references(obj, "convert")]
    sites = polls.call_sites(elf.get_section_by_name(".gcc_except_table.convert").data(), 0)
    # PC32 table entries target .text.convert. Subtract the entry offset
    # because the machine adds the table base, not the current entry.
    symbols = elf.get_section_by_name(".symtab")
    require(elf.get_section_by_name(".rodata.convert").data() == bytes(16), "table extent")
    jumps = []
    for r in elf.get_section_by_name(".rela.rodata.convert").iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        require(sym["st_value"] == 0 and elf.get_section(sym["st_shndx"]).name == ".text.convert",
                "table section")
        require(r["r_info_type"] == 2 and r["r_offset"] == 4 * len(jumps), "table relocation")
        jumps.append(r["r_addend"] - r["r_offset"])
    return body, rels, jumps, sites


def compare(model, target, table, sites):
    body, rels, jumps, pads = model
    require(len(body) == len(target) == END - START and len(rels) == 7, "extent or masks")
    result = polls.measure(body, target, rels)
    require(pads == sites and len(sites) == 4, "exception ranges")
    require(jumps == table and len(jumps) == 4, "jump table")
    mapping = {}
    for rel in rels:
        off, sym = rel["offset"], rel["symbol"]
        candidates = [pair for key, pair in EDGES.items() if key in sym]
        require(len(candidates) == 1, "unknown symbol")
        kind, expected = candidates[0]
        require((rel["type"], rel["width"], rel["addend"]) == (kind, 4, -4), "relocation form")
        require(body[off:off+4] == bytes(4), "placed operand")
        dest = START + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(dest == expected, f"wrong destination at +{off:#x}")
        require(mapping.setdefault(sym, hex(dest)) == hex(dest), "split symbol")
    require(len(mapping) == len(set(mapping.values())) == 6, "destination bijection")
    return result, mapping


def controls(model, target, table, sites):
    body, rels, jumps, pads = model
    swap = [dict(r) for r in rels]
    swap[2]["symbol"], swap[3]["symbol"] = swap[3]["symbol"], swap[2]["symbol"]
    cases = {
        "opcode": (bytes([body[0] ^ 1]) + body[1:], rels, jumps, pads),
        "truncation": (body[:-1], rels, jumps, pads),
        "masked callees exchanged": (body, swap, jumps, pads),
        "table arms exchanged": (body, rels, [jumps[0], jumps[2], jumps[1], jumps[3]], pads),
        "missing unwind row": (body, rels, jumps, pads[:-1]),
    }
    for label, other in cases.items():
        try:
            compare(other, target, table, sites)
        except ValueError:
            print("rejected", label)
            continue
        raise ValueError(f"accepted {label}")


def rebuild(target):
    source = (HERE / "convert.rs").read_text()
    model = extract(compile_object(source, OPTIONS))
    variants = [
        ("default LLVM", source, []),
        ("common sinking", source, OPTIONS[:1]),
        ("memory dependencies", source, OPTIONS[1:]),
        ("wrong missing-IP code", source.replace("-32001", "-32002"), OPTIONS),
        ("shared immutable input", source.replace("V4(std::cell::Cell<u8>)", "V4"), OPTIONS),
    ]
    for label, src, options in variants:
        require(src != source or options != OPTIONS, "variant no longer applies")
        code, refs, _, _ = extract(compile_object(src, options))
        detail = "extent differs"
        if len(code) == len(target):
            diff = polls.batch6.compare(code, target, refs)["non_relocation_difference_offsets"]
            require(diff, "accepted " + label)
            detail = f"non-relocation offsets {diff}"
        print(f"rejected {label} ({len(code)} B, {detail})")
    return model


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="controls run in every mode")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "wrong target")
    print(HERE.name, SHA)
    secs = polls.batch6.sections(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] <= va and va + size <= s["address"] + s["size"]
                and s["type"] != 8 and s["address"]]
        off = sec["offset"] + va - sec["address"]
        return raw[off:off+size]

    fde, = [f for f in polls.batch6.eh_frame_records(raw, secs)[1] if f["start"] == START]
    require((fde["end"], fde["lsda"]) == (END, LSDA), "FDE or LSDA")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    got = {a: d for a, k, d in struct.iter_unpack("<QQq", read(rela["address"], rela["size"]))
           if k == 8 and a in (0x64E2230, 0x64E2238, 0x64DF4C0)}
    require(got == {0x64E2230: START, 0x64E2238: 0x5BDBF30, 0x64DF4C0: 0x1680CAB}, "GOT")
    require(read(0x17041E5, 3) == bytes.fromhex("0fb607"), "drop tag read")
    message, = json.loads((HERE.parent / "RE-011-i3922-api-error-message/records.json").read_text())["records"]
    require(message["start"] == 0x174C930 and
            digest(read(message["start"], message["size"])) == message["target_body_sha256"],
            "message helper")
    target = read(START, END - START)
    table = [TABLE + d - START for d in struct.unpack("<4i", read(TABLE, 16))]
    sites = polls.call_sites(read(LSDA, 128), 0)
    records, blob = HERE / "records.json", HERE / "bodies.bin"
    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        model = rebuild(target)
    else:
        row, = json.loads(records.read_text())["records"]
        model = blob.read_bytes(), row["relocations"], row["jump_offsets"], row["call_sites"]
    result, mapping = compare(model, target, table, sites)
    controls(model, target, table, sites)
    body, rels, jumps, pads = model
    row = dict(start=START, end=END, target_body_sha256=digest(target), source_body_sha256=digest(body),
               source_offset=0, size=len(body), relocations=rels, destinations=mapping,
               jump_offsets=jumps, call_sites=pads, comparison=result)
    doc = dict(packet=HERE.name, component="evm-rpc", target_sha256=SHA,
               got={hex(k): hex(v) for k, v in got.items()}, records=[row])
    if args.write:
        blob.write_bytes(body)
        records.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    require(doc == json.loads(records.read_text()) and body == blob.read_bytes(), "packet drift")
    print(f"PASS {START:#x}..{END:#x} {len(body)} B raw={result['raw_equal_bytes']} "
          f"non-reloc diffs=0 relocations={len(rels)} destinations={len(mapping)}")
    print("jump offsets", jumps, "LSDA rows", pads)


if __name__ == "__main__":
    main()
