"""Static #3922 named transaction parameter reader replay. MIT."""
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
HARNESS = HERE.parent / "RE-011-i3922-jsonrpc-result-deserialize/harness"
spec = importlib.util.spec_from_file_location(
    "polls", HERE.parent / "RE-011-node115-evm-rpc-identity-batch-7/verify.py")
polls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(polls)
require, digest = polls.require, polls.digest
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOCK = "b0fcb5035fa36f29431e0ec98dc9eb5026b5633a8f702bf83e01c635c285eb8d"
START, END, LSDA = 0x16FFB20, 0x16FFC77, 0x196E60
BINDINGS = {
    "18deserialize_struct": (4, 0x1707920),
    "10peek_error": (4, 0x16FFC80),
    "_rjem_sdallocx": (9, 0x64DF4A0),
    "panic_in_cleanup": (9, 0x64DF4C0),
    "_Unwind_Resume": (4, 0x63F0A50),
}


def dependencies():
    # Keep the existing harness intact. Change exactly one crate in a temporary lock.
    cache = ROOT / "work/i3922-send-raw-params"
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        tmp = Path(td)
        for file in ("Cargo.toml", "Cargo.lock"):
            (tmp / file).write_bytes((HARNESS / file).read_bytes())
        (tmp / "src").mkdir()
        (tmp / "src/main.rs").write_bytes((HERE / "params.rs").read_bytes())
        cargo = ["cargo", "+1.95.0"]
        subprocess.run(cargo + ["update", "-q", "--offline", "-p", "bytes", "--precise", "1.11.1"],
                       cwd=tmp, check=True)
        require(digest((tmp / "Cargo.lock").read_bytes()) == LOCK, "lock drift")
        subprocess.run(cargo + ["build", "-q", "--release", "--offline", "--locked", "-j4",
                                "--target-dir", cache], cwd=tmp, check=True)
    return cache / "release/deps"


def visitor_literals(obj, name):
    """Follow PC32 references in the exact deserialize_struct selected by the wrapper."""
    elf = polls.ELFFile(io.BytesIO(obj))
    symbols = elf.get_section_by_name(".symtab")
    fields, descriptions = [], []
    for r in elf.get_section_by_name(".rela.text." + name).iter_relocations():
        if r["r_info_type"] != 2 or r["r_addend"] != -4:
            continue
        sym = symbols.get_symbol(r["r_info_sym"])
        if not isinstance(sym["st_shndx"], int):
            continue
        section = elf.get_section(sym["st_shndx"])
        data = section.data()
        if section.name.startswith(".rodata.") and data.isalpha():
            fields.append(data.decode())
        if len(data) == 16 and data[:8] == bytes(8):
            table = elf.get_section_by_name(".rela" + section.name)
            if table is None:
                continue
            ptr, = table.iter_relocations()
            require((ptr["r_offset"], ptr["r_info_type"], ptr["r_addend"]) == (0, 1, 0), "description")
            ref = symbols.get_symbol(ptr["r_info_sym"])
            text = elf.get_section(ref["st_shndx"]).data()
            require(len(text) == struct.unpack_from("<Q", data, 8)[0], "description length")
            descriptions.append(text.decode())
    field, = set(fields)
    require(len(fields) == 2, "missing and duplicate field references")
    description, = descriptions
    return dict(field=field, description=description)


def build(src, deps):
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
             "-C", "codegen-units=16", "-C", "lto=thin", "-C", "save-temps", "-L", f"dependency={deps}"]
    for crate in ("serde", "serde_json", "alloy_primitives", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{crate}-*.rlib")
        flags.extend(["--extern", f"{crate}={lib}"])
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        tmp = Path(td)
        (tmp / "params.rs").write_text(src)
        subprocess.run(flags + ["params.rs"], cwd=tmp, check=True)
        funcs = {}
        for file in tmp.glob("params.params*.rcgu.o"):
            obj = file.read_bytes()
            for names, body, _ in polls.object_functions(obj):
                if "10from_trait" in names[0] or "18deserialize_struct" in names[0]:
                    require(names[0] not in funcs, "duplicate function")
                    funcs[names[0]] = (body, obj)
    name, = [s for s in funcs if "10from_trait" in s]
    body, obj = funcs[name]
    rels = [dict(offset=o, width=4, type=k, addend=a, symbol=s)
            for o, k, a, s in polls.references(obj, name)]
    visitor, = [r["symbol"] for r in rels if "18deserialize_struct" in r["symbol"]]
    code, owner = funcs[visitor]
    elf = polls.ELFFile(io.BytesIO(obj))
    sites = polls.call_sites(elf.get_section_by_name(".gcc_except_table." + name).data(), 0)
    return body, rels, sites, visitor_literals(owner, visitor), len(code)


def compare(body, target, rels, literals, expected):
    require(len(body) == len(target) == END - START and len(rels) == 6, "extent or masks")
    result = polls.measure(body, target, rels)
    edges = {}
    for r in rels:
        off, sym = r["offset"], r["symbol"]
        require(body[off:off+4] == bytes(4) and (r["addend"], r["width"]) == (-4, 4), "placement")
        pair, = [v for k, v in BINDINGS.items() if k in sym]
        dest = START + off + 4 + struct.unpack_from("<i", target, off)[0]
        require((r["type"], dest) == pair and edges.setdefault(sym, dest) == dest, "callee")
    require(len(edges) == len(set(edges.values())) == 5, "symbol aliases")
    require(literals == expected, "visitor literals")
    return result, edges


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="controls run in every mode")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "target")
    print(HERE.name, SHA)
    secs = polls.batch6.sections(raw)
    fdes = {f["start"]: f for f in polls.batch6.eh_frame_records(raw, secs)[1]}

    def read(va, size):
        s, = [s for s in secs if s["address"] and s["type"] != 8
              and s["address"] <= va and va + size <= s["address"] + s["size"]]
        off = va - s["address"] + s["offset"]
        return raw[off:off+size]

    require((fdes[START]["end"], fdes[START]["lsda"]) == (END, LSDA), "frame")
    for va, prefix, dest in [(0x16B3F57, b"\xe8", START), (0x1707993, b"\xe8", 0x16FFC80),
                             (0x1707D42, b"\x48\x8d\x05", 0x47E5B2),
                             (0x1707F23, b"\x48\x8d\x05", 0x47E5B2),
                             (0x1707EF2, b"\x48\x8d\x35", 0x640BF58)]:
        at = va + len(prefix)
        require(read(va, len(prefix)) == prefix and
                at + 4 + struct.unpack("<i", read(at, 4))[0] == dest, "reference")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    dyn = {a: d for a, k, d in struct.iter_unpack("<QQq", read(rela["address"], rela["size"]))
           if k == 8 and a in (0x640BF58, 0x64DF4A0, 0x64DF4C0)}
    require(dyn == {0x640BF58: 0x47E5B7, 0x64DF4A0: 0x635DE30, 0x64DF4C0: 0x1680CAB}, "data slots")
    size, = struct.unpack("<Q", read(0x640BF60, 8))
    expected = dict(field=read(0x47E5B2, 5).decode(), description=read(dyn[0x640BF58], size).decode())
    require(expected == dict(field="bytes", description="struct ParamsObject with 1 element"), "target type")
    target = read(START, END - START)
    packet, blob = HERE / "records.json", HERE / "bodies.bin"
    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        deps = dependencies()
        src = (HERE / "params.rs").read_text()
        body, rels, sites, literals, length = build(src, deps)
        variant = src.replace("bytes:", "payload:").replace(".bytes", ".payload")
        bad, fields, _, renamed, _ = build(variant, deps)
        require(bad == body and renamed["field"] == "payload", "wrong-field control")
        try:
            compare(bad, target, fields, renamed, expected)
        except ValueError as exc:
            require(str(exc) == "visitor literals", "wrong rejection reason")
            print("rejected payload field despite identical wrapper bytes and matching destinations")
        else:
            raise ValueError("accepted wrong visitor")
    else:
        row, = json.loads(packet.read_bytes())["records"]
        body, rels, sites = blob.read_bytes(), row["relocations"], row["call_sites"]
        literals, length = row["literals"], row["visitor_size"]
    require(sites == polls.call_sites(read(LSDA, 128), 0), "landing pads")
    result, edges = compare(body, target, rels, literals, expected)
    for off in [0] + [r["offset"] for r in rels]:
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            compare(body, bad, rels, literals, expected)
        except ValueError:
            continue
        raise ValueError("accepted corruption")
    row = dict(start=START, end=END, size=len(body), source_offset=0, source_body_sha256=digest(body),
               target_body_sha256=digest(target), relocations=rels, destinations=edges, comparison=result,
               literals=literals, visitor_size=length, call_sites=sites)
    doc = dict(packet=HERE.name, component="evm-rpc", target_sha256=SHA, lock_sha256=LOCK, records=[row])
    if args.write:
        packet.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        blob.write_bytes(body)
    require(doc == json.loads(packet.read_bytes()) and blob.read_bytes() == body, "packet drift")
    print(f"visitor {length} vs {fdes[0x1707920]['end'] - 0x1707920} B, no visitor credit")
    print(f"PASS {START:#x}..{END:#x} {len(body)} B raw={result['raw_equal_bytes']} "
          f"0 non-relocation diffs, 5 destinations, {len(sites)} LSDA rows, 7 corruptions rejected")


if __name__ == "__main__":
    main()
