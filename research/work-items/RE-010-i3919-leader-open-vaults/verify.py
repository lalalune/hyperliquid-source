#!/usr/bin/env python3
"""RE-010 #3919: open vaults a user leads, collected by approve_agent, relocation-qualified against node #115.

Default: check the committed unplaced compiler body (body.bin) and records.json against the node.
--build: rebuild the probe twice offline (rustc 1.95.0), require the committed body, relocations and LSDA rows, then
build the negative controls and require their recorded sizes. --write: store new output.
The node binary is read, never executed. No target byte is written into the rebuilt body.
"""
import argparse
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from action_wire_signing_digest_115 import Image  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
SIZE = 1168
START = 0x5B743C0
# Fields in body order: (offset, label, rebuilt symbol part, check). got = RELATIVE slot to an FDE start,
# import = named dynamic symbol slot, direct = PLT32 to an FDE start, plt = PLT32 to the stub of a named dynamic symbol.
FIELDS = [
    (0x74, "tree_iter_next", "4next17h", "direct"), (0xDF, "malloc", "_rjem_malloc", "got"),
    (0xFA, "memcpy", "memcpy", "import"), (0x189, "malloc", "_rjem_malloc", "got"),
    (0x284, "tree_iter_next", "4next17h", "direct"), (0x2EF, "malloc", "_rjem_malloc", "got"),
    (0x30A, "memcpy", "memcpy", "import"), (0x39C, "reserve", "do_reserve_and_handle17h", "direct"),
    (0x41D, "handle_error", "raw_vec12handle_error", "got"), (0x42B, "handle_error", "raw_vec12handle_error", "got"),
    (0x43D, "handle_error", "raw_vec12handle_error", "got"), (0x455, "sdallocx", "_rjem_sdallocx", "got"),
    (0x46D, "sdallocx", "_rjem_sdallocx", "got"), (0x475, "unwind_resume", "_Unwind_Resume", "plt"),
    (0x484, "drop_rows", "drop_in_place", "direct"), (0x48C, "unwind_resume", "_Unwind_Resume", "plt"),
]
CLOSURE = ".filter_map(|(a, v)| if v.leader == user && !v.closed { Some((v.name.clone(), *a)) } else { None })"
NEGATIVES = [
    ("filter then map", "vaults/src/lib.rs", CLOSURE,
     ".filter(|(_, v)| v.leader == user && !v.closed).map(|(a, v)| (v.name.clone(), *a))"),
    ("16 codegen units for the model crate", "Cargo.toml", "codegen-units = 7", "codegen-units = 16"),
]


def clean(name):
    """Symbol without the hash suffixes, which depend on the checkout path."""
    name = name.split(".llvm.")[0]
    if name.startswith("anon."):
        return "anon"
    at = name.rfind("17h")
    return name[:at + 3] if at >= 0 and len(name) == at + 20 else name


def uleb(raw, at):
    value = shift = 0
    while True:
        byte = raw[at]
        at += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, at


def call_sites(raw):
    """[start, length, landing pad, action] rows of one LSDA."""
    require(raw[0] == 0xFF, "omitted landing-pad base")
    at = 2 if raw[1] == 0xFF else uleb(raw, 2)[1]
    require(raw[at] == 1, "uleb128 call sites")
    size, at = uleb(raw, at + 1)
    end, rows = at + size, []
    while at < end:
        row = []
        for _ in range(4):
            value, at = uleb(raw, at)
            row.append(value)
        rows.append(row)
    return rows


def build(change=None):
    """Compile a copy of the probe in the checkout (its vendored paths are relative) and return the body, fields and LSDA rows."""
    with tempfile.TemporaryDirectory(dir=HERE.parent, prefix=".leader-open-vaults-") as folder:
        probe = Path(folder) / "probe"
        # Same depth below the root as the committed probe keeps the relative dependency paths valid.
        shutil.copytree(HERE / "probe", probe)
        if change is not None:
            _, name, old, new = change
            text = (probe / name).read_text()
            require(text.count(old) == 1, "negative control anchor")
            (probe / name).write_text(text.replace(old, new))
        out = Path(folder) / "target"
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--locked", "--jobs", "4",
                        "--manifest-path", str(probe / "Cargo.toml"), "-p", "vaults", "--target", "x86_64-unknown-linux-gnu",
                        "--target-dir", str(out)], check=True, cwd=ROOT, stderr=subprocess.DEVNULL,
                       env={**os.environ, "CARGO_INCREMENTAL": "0",
                            "RUSTFLAGS": "-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all"})
        found = []
        for path in sorted((out / "x86_64-unknown-linux-gnu/release/deps").glob("vaults.vaults.*.rcgu.o")):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            symtab = elf.get_section_by_name(".symtab")
            for sym in symtab.iter_symbols() if symtab else ():
                if not (sym["st_info"]["type"] == "STT_FUNC" and type(sym["st_shndx"]) is int
                        and "spec_from_iter" in sym.name and "9from_iter17h" in sym.name):
                    continue
                section = elf.get_section(sym["st_shndx"])
                require(sym["st_value"] == 0 and sym["st_size"] == section.data_size, "function is its own section")
                rows = []
                for r in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                    s = symtab.get_symbol(r["r_info_sym"])
                    name = s.name or elf.get_section(s["st_shndx"]).name
                    rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"],
                                     symbol=clean(name)))
                name = section.name[len(".text."):]
                lsda = call_sites(elf.get_section_by_name(".gcc_except_table." + name).data())
                found.append((section.data(), sorted(rows, key=lambda row: row["offset"]), lsda))
        require(len(found) == 1, "one collect body")
        return found[0]


def imports(image):
    """GOT slots bound to dynamic symbols (GLOB_DAT and JUMP_SLOT)."""
    elf = ELFFile(io.BytesIO(image.blob))
    symbols = elf.get_section_by_name(".dynsym")
    rows = [r for name in (".rela.dyn", ".rela.plt") for r in elf.get_section_by_name(name).iter_relocations()]
    return {r["r_offset"]: symbols.get_symbol(r["r_info_sym"]).name for r in rows if r["r_info_type"] in (6, 7)}


def bind(image, body, rows, start, names):
    """Check every relocation field of one copy against the #115 bytes; return the native body and bound rows."""
    native = bytes(image.blob[image.offset(start):image.offset(start) + SIZE])
    require(len(rows) == len(FIELDS), "relocation count")
    relative, bound = image.relative(), []
    for row, (offset, label, part, how) in zip(rows, FIELDS):
        off = row["offset"]
        kind = 4 if how in ("direct", "plt") else 9
        require(off == offset and row["kind"] == kind and part in row["symbol"], "field %s at %#x" % (label, off))
        require(body[off:off + 4] == bytes(4), "unplaced field " + label)
        # The symbol address: the PC-relative field holds S + A - P.
        dest = start + off + struct.unpack_from("<i", native, off)[0] - row["addend"]
        out = dict(row, label=label, destination=hex(dest))
        if how == "got":
            require(row["addend"] == -4 and dest in relative, "RELATIVE GOT slot " + label)
            function = relative[dest]
            image.exact_fde(function)
            out["got_function"] = hex(function)
        elif how == "import":
            require(row["addend"] == -4 and names.get(dest) == part, "import slot " + label)
        else:
            require(row["addend"] == -4 and native[off - 1] == body[off - 1] == 0xE8, "direct call " + label)
            if how == "plt":
                stub = bytes(image.blob[image.offset(dest):image.offset(dest) + 6])
                slot = dest + 6 + struct.unpack_from("<i", stub, 2)[0]
                require(stub[:2] == b"\xff\x25" and names.get(slot) == part, "PLT stub " + label)
            else:
                image.exact_fde(dest)
        bound.append(out)
    # One symbol has one address.
    seen = {}
    for row in bound:
        require(seen.setdefault(row["label"], row["destination"]) == row["destination"], "one address per symbol")
    return native, bound


def native_lsda(image, start):
    fdes = eh_frame_records(image.blob, image.sections)[1]
    row = next(f for f in fdes if f["start"] == start)
    at = image.offset(row["lsda"])
    return call_sites(bytes(image.blob[at:at + 256]))


def record(image, found):
    require(image.exact_fde(START) == (START, START + SIZE), "complete FDE %#x" % START)
    body, rows, lsda = found
    require(len(body) == SIZE, "rebuilt size")
    native, bound = bind(image, body, rows, START, imports(image))
    result = compare(body, native, bound)
    require(result["relocation_qualified"], "non-relocation difference")
    require(lsda == native_lsda(image, START), "LSDA call sites")
    masked = {i for r in bound for i in range(r["offset"], r["offset"] + 4)}
    mutations = 0
    for i in set(range(SIZE)) - masked:
        # A changed byte outside the fields is rejected whatever the bit: test the lowest one of each byte.
        mutated = bytearray(body)
        mutated[i] ^= 1
        require(not compare(bytes(mutated), native, bound)["relocation_qualified"], "mutation accepted")
        mutations += 1
    return dict(start=START, end=START + SIZE, source_offset=0, source_body_sha256=digest(body),
                target_body_sha256=digest(native), relocations=bound, lsda_call_sites=lsda, comparison=result,
                rejected_mutations=mutations)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    blob = NODE.read_bytes()
    require(digest(blob) == SHA, "wrong #115 digest")
    image = Image(blob)
    doc_path, bin_path = HERE / "records.json", HERE / "body.bin"
    if args.build or args.write:
        found = build()
        require(build() == found, "repeat build differs")
        controls = []
        for change in NEGATIVES:
            size = len(build(change)[0])
            require(size != SIZE, "negative control matches: " + change[0])
            controls.append(dict(change=change[0], bytes=size))
        doc = dict(packet=HERE.name, target=dict(path="artifacts/node/115/hl-node", sha256=SHA),
                   toolchain="rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units (7 for the model crate)",
                   records=[record(image, found)], negative_controls=controls)
        if args.write:
            bin_path.write_bytes(found[0])
            doc_path.write_text(json.dumps(doc, indent=1) + "\n")
        require(bin_path.read_bytes() == found[0], "committed body differs from the rebuild")
        require(json.loads(doc_path.read_text()) == json.loads(json.dumps(doc)), "committed records differ")
    doc = json.loads(doc_path.read_text())
    rec, = doc["records"]
    rows = [{k: row[k] for k in ("offset", "width", "kind", "addend", "symbol")} for row in rec["relocations"]]
    again = record(image, (bin_path.read_bytes(), rows, rec["lsda_call_sites"]))
    require(json.loads(json.dumps(again)) == rec, "records replay")
    c = rec["comparison"]
    print(hex(START), "FDE %d B" % SIZE, "raw-equal %d" % c["raw_equal_bytes"], "relocation bytes %d" % c["relocation_bytes"],
          "non-relocation equal %d/%d" % (c["equal_non_relocation_bytes"], c["non_relocation_bytes"]),
          "LSDA rows %d" % len(rec["lsda_call_sites"]), "mutations rejected %d" % rec["rejected_mutations"])
    print("negative controls", json.dumps(doc["negative_controls"]))
    print("OK")


if __name__ == "__main__":
    main()
