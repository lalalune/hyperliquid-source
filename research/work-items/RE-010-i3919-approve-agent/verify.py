#!/usr/bin/env python3
"""RE-010 #3919: Exchange::approve_agent, timed and recording copies, relocation-qualified against node #115.

Default: check the committed unplaced compiler bodies (bodies.bin) and records.json against the node.
--build: rebuild the probe twice offline (rustc 1.95.0), require the committed bodies, relocations and LSDA rows,
then build the negative control and require its recorded difference. --write: store new output.
The node binary is read, never executed. No target byte is written into a rebuilt body.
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
SIZE = 3451
# copy, exported fn pointer of the monomorph, FDE start, displacement of the fields after +0x7c0
COPIES = [("recording", "APPROVE_RECORDING", 0x560B9F0, 0xB70), ("timed", "APPROVE_TIMED", 0x560C770, 0)]
MAX = "ded6ff7f7f510100ffc99a3b"  # chrono NaiveDateTime::MAX
# Fields in body order: (offset, label, rebuilt symbol part, check). got = RELATIVE slot to an FDE start,
# import = named dynamic symbol slot, data = content of the constant, direct = PLT32 to an FDE start,
# plt = PLT32 to the stub of a named dynamic symbol.
FIELDS = [
    (0x136, "address_hash", "4hash17h", "direct"), (0x16B, "account_find", "4find17h", "direct"),
    (0x1C1, "address_hash", "4hash17h", "direct"), (0x201, "spot_find", "4find17h", "direct"),
    (0x295, "six_seconds", ".LCPI", "data"), (0x29B, "duration_from_seconds", "duration_from_seconds17h", "got"),
    (0x2FB, "overflowing_add_signed", "overflowing_add_signed17h", "got"), (0x37A, "add_days", "add_days17h", "got"),
    (0x3C5, "datetime_max", "anon", "data"), (0x3CC, "datetime_max", "anon", "data"),
    (0x3D3, "datetime_max", "anon", "data"), (0x421, "half_year", ".LCPI", "data"),
    (0x427, "duration_from_seconds", "duration_from_seconds17h", "got"),
    (0x47D, "overflowing_add_signed", "overflowing_add_signed17h", "got"), (0x4DC, "add_days", "add_days17h", "got"),
    (0x519, "datetime_max", "anon", "data"), (0x520, "datetime_max", "anon", "data"),
    (0x527, "datetime_max", "anon", "data"), (0x56C, "pending_index", "12get_index_of17h", "direct"),
    (0x61C, "approve_main", "approve_main", "got"), (0x67B, "sdallocx", "_rjem_sdallocx", "got"),
    (0x6E5, "chain_config", "chain_config", "got"), (0x711, "memcmp", "memcmp", "import"),
    (0x845, "erase_extra", "erase_extra", "got"), (0x86C, "sdallocx", "_rjem_sdallocx", "got"),
    (0x8E5, "sub_accounts", "3get17h", "direct"), (0x94C, "volume_fold", "4fold17h", "direct"),
    (0xA8E, "approve_extra", "approve_extra", "got"), (0xC37, "open_vaults_from_iter", "from_iter", "direct"),
    (0xC67, "sdallocx", "_rjem_sdallocx", "got"), (0xCC1, "sdallocx", "_rjem_sdallocx", "got"),
    (0xD02, "sdallocx", "_rjem_sdallocx", "got"), (0xD6F, "sdallocx", "_rjem_sdallocx", "got"),
    (0xD77, "unwind_resume", "_Unwind_Resume", "plt"),
]
CONSTANTS = {"six_seconds": struct.pack("<d", 6.0), "half_year": struct.pack("<d", 15552000.0)}
# Same steps, but the time bounds are tested as a range (`!contains`): the comparison order changes.
NEGATIVE = [("if until < support::add_seconds(&self.now, 6.0) || until > support::add_seconds(&self.now, 15552000.0) {",
             "if until > support::add_seconds(&self.now, 15552000.0) || until < support::add_seconds(&self.now, 6.0) {")]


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


def build(source=None):
    """Compile a copy of the probe in the checkout (its vendored paths are relative) and return the two bodies."""
    with tempfile.TemporaryDirectory(dir=HERE.parent, prefix=".approve-agent-") as folder:
        probe = Path(folder) / "probe"
        # Same depth below the root as the committed probe keeps the relative dependency paths valid.
        shutil.copytree(HERE / "probe", probe)
        if source is not None:
            (probe / "ag/src/lib.rs").write_text(source)
        out = Path(folder) / "target"
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--locked", "--jobs", "4",
                        "--manifest-path", str(probe / "Cargo.toml"), "-p", "ag", "--target", "x86_64-unknown-linux-gnu",
                        "--target-dir", str(out)], check=True, cwd=ROOT, stderr=subprocess.DEVNULL,
                       env={**os.environ, "CARGO_INCREMENTAL": "0",
                            "RUSTFLAGS": "-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all"})
        found, objects, defined = {}, [], {}
        for path in sorted((out / "x86_64-unknown-linux-gnu/release/deps").glob("ag.*.rcgu.o")):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            if elf.get_section_by_name(".symtab") is None:
                continue
            objects.append(elf)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] == "STT_OBJECT" and type(sym["st_shndx"]) is int:
                    raw = elf.get_section(sym["st_shndx"]).data()
                    defined[sym.name] = raw[sym["st_value"]:sym["st_value"] + sym["st_size"]]
        for elf in objects:
            symtab = elf.get_section_by_name(".symtab")
            for pointer in symtab.iter_symbols():
                role = next((c[0] for c in COPIES if c[1] == pointer.name), None)
                if role is None or type(pointer["st_shndx"]) is not int:
                    continue
                table = elf.get_section_by_name(".rela" + elf.get_section(pointer["st_shndx"]).name)
                entry, = table.iter_relocations()
                target = symtab.get_symbol(entry["r_info_sym"])
                section = elf.get_section(target["st_shndx"])
                require(entry["r_info_type"] == 1 and entry["r_addend"] == 0 and target["st_value"] == 0,
                        "pointer to a whole function section")
                rows = []
                for r in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                    s = symtab.get_symbol(r["r_info_sym"])
                    name = s.name or elf.get_section(s["st_shndx"]).name
                    data = None
                    if r["r_info_type"] == 2:
                        if type(s["st_shndx"]) is int:
                            raw = elf.get_section(s["st_shndx"]).data()[s["st_value"]:]
                        else:
                            raw = defined[name]
                        want = 8 if name.startswith(".LCPI") else 12
                        data = raw[r["r_addend"] + 4:want].hex()
                    rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"],
                                     symbol=clean(name), data=data))
                name = section.name[len(".text."):]
                lsda = call_sites(elf.get_section_by_name(".gcc_except_table." + name).data())
                found[role] = (section.data(), sorted(rows, key=lambda row: row["offset"]), lsda)
        require(set(found) == {c[0] for c in COPIES}, "both monomorphs built")
        return found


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
        kind = {"direct": 4, "plt": 4, "data": 2}.get(how, 9)
        require(off == offset and row["kind"] == kind and part in row["symbol"], "field %s at %#x" % (label, off))
        require(body[off:off + 4] == bytes(4), "unplaced field " + label)
        # The symbol address: the PC-relative field holds S + A - P.
        dest = start + off + struct.unpack_from("<i", native, off)[0] - row["addend"]
        out = dict(row, label=label, destination=hex(dest))
        if how == "data":
            at = dest + row["addend"] + 4
            want = bytes.fromhex(row["data"])
            whole = CONSTANTS.get(label, bytes.fromhex(MAX))
            require(len(want) > 0 and want == whole[row["addend"] + 4:], "rebuilt constant " + label)
            require(bytes(image.blob[image.offset(at):image.offset(at) + len(want)]) == want, "data content " + label)
        elif how == "got":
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
    # One symbol has one address; the two hash monomorphs share one address in the node.
    seen = {}
    for row in bound:
        require(seen.setdefault(row["label"], row["destination"]) == row["destination"], "one address per symbol")
    return native, bound


def native_lsda(image, start):
    fdes = eh_frame_records(image.blob, image.sections)[1]
    row = next(f for f in fdes if f["start"] == start)
    at = image.offset(row["lsda"])
    return call_sites(bytes(image.blob[at:at + 256]))


def records(image, found):
    names = imports(image)
    bodies, out = b"", []
    for role, _, start, shift in COPIES:
        require(image.exact_fde(start) == (start, start + SIZE), "complete FDE %#x" % start)
        body, rows, lsda = found[role]
        require(len(body) == SIZE, "rebuilt size %s" % role)
        native, bound = bind(image, body, rows, start, names)
        result = compare(body, native, bound)
        require(result["relocation_qualified"], "non-relocation difference in %s" % role)
        require(lsda == native_lsda(image, start), "LSDA call sites %s" % role)
        masked = {i for r in bound for i in range(r["offset"], r["offset"] + 4)}
        mutations = 0
        for i in range(SIZE):
            if i in masked:
                continue
            # A changed byte outside the fields is rejected whatever the bit: test the lowest one of each byte.
            mutated = bytearray(body)
            mutated[i] ^= 1
            require(not compare(bytes(mutated), native, bound)["relocation_qualified"], "mutation accepted")
            mutations += 1
        out.append(dict(role=role, start=start, end=start + SIZE, state_shift=shift, source_offset=len(bodies),
                        source_body_sha256=digest(body), target_body_sha256=digest(native), relocations=bound,
                        lsda_call_sites=lsda, comparison=result, rejected_mutations=mutations))
        bodies += body
    return bodies, out


def negative(found, image):
    """The changed source and the swapped copy must both fail."""
    body, rows, _ = found["recording"]
    start = COPIES[0][2]
    native = bytes(image.blob[image.offset(start):image.offset(start) + SIZE])
    masked = {i for r in rows for i in range(r["offset"], r["offset"] + 4)}
    if len(body) != SIZE:
        return dict(change="time bounds tested in the other order", bytes=len(body))
    diff = [i for i in range(SIZE) if body[i] != native[i] and i not in masked]
    require(len(diff) > 0, "negative control matches")
    return dict(change="time bounds tested in the other order", bytes=len(body), non_relocation_differences=len(diff))


def swapped(image, bodies, recs):
    """The recording body against the timed FDE: only the shifted state displacements differ."""
    body = bodies[:SIZE]
    start = recs[1]["start"]
    native = bytes(image.blob[image.offset(start):image.offset(start) + SIZE])
    masked = {i for f in FIELDS for i in range(f[0], f[0] + 4)}
    return [i for i in range(SIZE) if body[i] != native[i] and i not in masked]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    blob = NODE.read_bytes()
    require(digest(blob) == SHA, "wrong #115 digest")
    image = Image(blob)
    doc_path, bin_path = HERE / "records.json", HERE / "bodies.bin"
    if args.build or args.write:
        found = build()
        require(build() == found, "repeat build differs")
        bodies, recs = records(image, found)
        source = (HERE / "probe/ag/src/lib.rs").read_text()
        for old, new in NEGATIVE:
            require(source.count(old) == 1, "negative control anchor")
            source = source.replace(old, new)
        doc = dict(packet=HERE.name, target=dict(path="artifacts/node/115/hl-node", sha256=SHA),
                   toolchain="rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units (6 for the model crate)",
                   records=recs, swapped_copy_difference_offsets=swapped(image, bodies, recs),
                   negative_control=negative(build(source), image))
        if args.write:
            bin_path.write_bytes(bodies)
            doc_path.write_text(json.dumps(doc, indent=1) + "\n")
        require(bin_path.read_bytes() == bodies, "committed bodies differ from the rebuild")
        require(json.loads(doc_path.read_text()) == json.loads(json.dumps(doc)), "committed records differ")
    doc = json.loads(doc_path.read_text())
    bodies = bin_path.read_bytes()
    require(len(bodies) == SIZE * len(COPIES) and len(doc["records"]) == len(COPIES), "packet extent")
    keep = ("offset", "width", "kind", "addend", "symbol", "data")
    found = {r["role"]: (bodies[r["source_offset"]:r["source_offset"] + SIZE],
                         [{k: row[k] for k in keep} for row in r["relocations"]], r["lsda_call_sites"])
             for r in doc["records"]}
    again, recs = records(image, found)
    require(again == bodies and json.loads(json.dumps(recs)) == doc["records"], "records replay")
    require(swapped(image, bodies, recs) == doc["swapped_copy_difference_offsets"] != [], "swapped copy")
    for rec in recs:
        c = rec["comparison"]
        print(rec["role"], hex(rec["start"]), "FDE %d B" % SIZE, "raw-equal %d" % c["raw_equal_bytes"],
              "relocation bytes %d" % c["relocation_bytes"], "non-relocation equal %d/%d"
              % (c["equal_non_relocation_bytes"], c["non_relocation_bytes"]), "LSDA rows %d" % len(rec["lsda_call_sites"]),
              "mutations rejected %d" % rec["rejected_mutations"])
    print("swapped copy: %d differing non-relocation bytes" % len(doc["swapped_copy_difference_offsets"]))
    print("negative control", json.dumps(doc["negative_control"]))
    print("OK")


if __name__ == "__main__":
    main()
