"""Static #3922 API error destructor comparison. MIT."""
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
DROP, OBJECT, NESTED = 0x17041E0, 0x17046B0, 0x17049C0
TABLE = 0x47E1C0
# Exclusive end, LSDA, number of compiler references, monomorphization.
FRAMES = {
    DROP: (0x170435B, 0x197280, 8, "rpc_drop..Error$GT$"),
    OBJECT: (0x17046FA, None, 2, "rpc_drop..ErrorObject$GT$"),
    NESTED: (0x1704AA2, 0x197344, 4, "rpc_drop..tm..T$GT$"),
}
DEPS = HERE.parent / "RE-011-i3922-forwarder-response-drops/harness/Cargo.toml"
ANYHOW = ROOT / "src/node115-base/vendor/anyhow-1.0.86/src/lib.rs"


def extract(obj, name, body):
    elf = polls.ELFFile(io.BytesIO(obj))
    rels = [dict(offset=o, width=4, type=k, addend=a, symbol=s)
            for o, k, a, s in polls.references(obj, name)]
    lsda = elf.get_section_by_name(".gcc_except_table." + name)
    sites = polls.call_sites(lsda.data(), 0) if lsda else []
    jumps = []
    table = elf.get_section_by_name(".rela.rodata." + name)
    if table:
        symbols = elf.get_section_by_name(".symtab")
        require(elf.get_section_by_name(".rodata." + name).data() == bytes(144), "table size")
        for r in table.iter_relocations():
            sym = symbols.get_symbol(r["r_info_sym"])
            require(sym["st_value"] == 0 and elf.get_section(sym["st_shndx"]).name == ".text." + name,
                    "table section")
            require(r["r_info_type"] == 2 and r["r_offset"] == 4 * len(jumps), "table relocation")
            jumps.append(r["r_addend"] - r["r_offset"])
    return body, dict(symbol=name, relocations=rels, call_sites=sites, jump_offsets=jumps)


def compile_drop(source, libs):
    rust = ["rustc", "+1.95.0", "-O", "-C", "overflow-checks=yes"]
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        subprocess.run(rust + ["--edition=2018", "--crate-name=anyhow", "--crate-type=rlib",
                               "--cfg", 'feature="std"', "-Awarnings", str(ANYHOW), "-o",
                               "libanyhow.rlib"], cwd=tmp, check=True)
        cmd = rust + ["--edition=2021", "-C", "codegen-units=16", "--crate-type=staticlib",
                      "--crate-name=rpc_drop", "-L", f"dependency={libs}",
                      "--extern", "anyhow=libanyhow.rlib", "-C", "lto=thin", "-C", "save-temps"]
        for crate in ["bytes", "tikv_jemallocator"]:
            lib, = libs.glob(f"lib{crate}-*.rlib")
            cmd.extend(["--extern", f"{crate}={lib}"])
        (tmp / "main.rs").write_text(source)
        subprocess.run(cmd + ["main.rs", "-o", "libdrop.a"], cwd=tmp, check=True)
        models = {}
        for file in tmp.glob("libdrop.rpc_drop*.rcgu.o"):
            obj = file.read_bytes()
            for names, body, _ in polls.object_functions(obj):
                for va, (_, _, _, fragment) in FRAMES.items():
                    if "drop_in_place" in names[0] and fragment in names[0]:
                        require(va not in models, "duplicate symbol")
                        models[va] = extract(obj, names[0], body)
        require(models.keys() == FRAMES.keys(), "missing destructor")
        return models


def rebuild():
    cache = ROOT / "work/i3922-cancel-deps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q",
                    "--manifest-path", str(DEPS), "--target-dir", str(cache)], check=True)
    source = (HERE / "drop.rs").read_text()
    libs = cache / "release/deps"
    models = compile_drop(source, libs)
    body, meta = models[DROP]
    # A tag permutation can leave every text byte identical.
    swapped = source.replace("I20,\n    I21(String)", "I20(String),\n    I21")
    other, alternate = compile_drop(swapped, libs)[DROP]
    changed = [i for i, (a, b) in enumerate(zip(meta["jump_offsets"], alternate["jump_offsets"]))
               if a != b]
    require(body == other and changed == [20, 21], "tag permutation control")
    print("rejected switched ownership tags (identical compiler text, table differs at 20 and 21)")
    shorter = source.replace("I34(u64, u64, ErrorObject)", "I34(u64, ErrorObject)")
    other, _ = compile_drop(shorter, libs)[DROP]
    diff = polls.batch6.compare(other, body, meta["relocations"])["non_relocation_difference_offsets"]
    require(diff, "tag 34 offset control")
    print("rejected one-word tag 34 prefix at non-relocation offsets", diff)
    return models


def compare(start, model, expected, target, jumps, sites):
    body, meta = model
    require(len(body) == len(target) and len(meta["relocations"]) == FRAMES[start][2], "extent or masks")
    result = polls.measure(body, target, meta["relocations"])
    require(meta["call_sites"] == sites, "landing pads")
    require(meta["jump_offsets"] == jumps, "table entries")
    mapping = {}
    for rel in meta["relocations"]:
        sym, off = rel["symbol"], rel["offset"]
        require(sym in expected, "unknown compiler reference")
        kind, dest = expected[sym]
        require((rel["type"], rel["width"], rel["addend"]) == (kind, 4, -4), "relocation form")
        require(body[off:off+4] == bytes(4), "placed operand")
        actual = start + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(actual == dest, "destination")
        mapping[sym] = hex(actual)
    require(len(mapping) == len(set(mapping.values())), "destination collision")
    return result, mapping


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="controls run in every mode")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "node digest")
    print(HERE.name, SHA, flush=True)
    secs = polls.batch6.sections(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] <= va and va + size <= s["address"] + s["size"]
                and s["type"] != 8 and s["address"]]
        off = sec["offset"] + va - sec["address"]
        return raw[off:off+size]

    for call in [0x170514A, 0x1705169]:
        opcode, delta = struct.unpack("<Bi", read(call, 5))
        require(opcode == 0xE8 and call + 5 + delta == DROP, "converter edge")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    require((0x64DF4A0, 8, 0x635DE30) in struct.iter_unpack("<QQq", read(rela["address"], rela["size"])),
            "allocator GOT")
    fdes = {f["start"]: f for f in polls.batch6.eh_frame_records(raw, secs)[1] if f["start"] in FRAMES}
    records, blob = HERE / "records.json", HERE / "bodies.bin"
    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        models = rebuild()
    else:
        stored = blob.read_bytes()
        models = {r["start"]: (stored[r["source_offset"]:r["source_offset"]+r["size"]],
                                {k: r[k] for k in ("symbol", "relocations", "call_sites", "jump_offsets")})
                  for r in json.loads(records.read_text())["records"]}
    expected = {".rodata." + models[DROP][1]["symbol"]: (2, TABLE),
                models[OBJECT][1]["symbol"]: (4, OBJECT), models[NESTED][1]["symbol"]: (4, NESTED),
                "_rjem_sdallocx": (9, 0x64DF4A0), "_Unwind_Resume": (4, 0x63F0A50)}
    rows, data = [], bytearray()
    for start, (end, lsda, _, fragment) in FRAMES.items():
        fde = fdes[start]
        require(fde["end"] == end and (fde["lsda"] or None) == lsda, "FDE or LSDA")
        target = read(start, end - start)
        sites = polls.call_sites(read(lsda, 128), 0) if lsda else []
        jumps = [TABLE + d - start for d in struct.unpack("<36i", read(TABLE, 144))] if start == DROP else []
        body, meta = models[start]
        require(fragment in meta["symbol"], "wrong monomorphization")
        params = expected, target, jumps, sites
        result, mapping = compare(start, models[start], *params)
        if start == DROP:
            require(set(mapping) == set(expected), "missing destination")
            swap = [dict(r) for r in meta["relocations"]]
            swap[2]["symbol"], swap[3]["symbol"] = swap[3]["symbol"], swap[2]["symbol"]
            for label, bad in [
                ("opcode", (bytes([body[0] ^ 1]) + body[1:], meta)),
                ("exchanged helpers", (body, dict(meta, relocations=swap))),
                ("wrong table", (body, dict(meta, jump_offsets=jumps[::-1]))),
                ("truncated extent", (body[:-1], meta)),
            ]:
                try:
                    compare(start, bad, *params)
                except ValueError:
                    print("rejected", label)
                    continue
                raise ValueError(f"accepted {label}")
        rows.append(dict(start=start, end=end, registered_here=start == DROP, size=len(body),
                         source_offset=len(data), source_body_sha256=digest(body),
                         target_body_sha256=digest(target), **meta, destinations=mapping, comparison=result))
        data.extend(body)
        print(f"PASS {start:#x} {len(body)} B raw={result['raw_equal_bytes']} non-reloc diffs=0 "
              f"edges={len(meta['relocations'])} destinations={len(mapping)} jumps={len(jumps)} "
              f"LSDA rows={len(sites)} registered here={start == DROP}")
    doc = dict(packet=HERE.name, component="evm-rpc", target_sha256=SHA, records=rows)
    if args.write:
        blob.write_bytes(data)
        records.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    require(doc == json.loads(records.read_text()) and data == blob.read_bytes(), "packet drift")


if __name__ == "__main__":
    main()
