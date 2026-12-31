"""Reproduce #3921 response codecs from unlinked Rust ELF objects."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
         "--bin", "info_outcomes", "--", "-C", "save-temps"]
# ELF VAs for comparison only. Each pair is a key and its serialize_entry call.
FIELDS = {
    "OutcomeMeta": (0x2F16A00, [
        ("outcomes", 0x2EC5B60), ("questions", 0x2EC3740),
        ("deployers", 0x2EC9150), ("feeScale", 0x2EBFD30)]),
    "Outcome": (0x2F16B80, [
        ("outcome", 0x2EBB830), ("name", 0x2EBC990), ("description", 0x2EBC990),
        ("sideSpecs", 0x2EBE140), ("quoteToken", 0x2EC25A0),
        ("venue", 0x2EBB1B0), ("deployerFeeScale", 0x2EBFD30)]),
}
# Two already registered callers serve only as witnesses. They add no windows.
FIELDS["Spec"] = (0x2F16D90, FIELDS["Outcome"][1])
WITNESSES = {"Settlement", "LinkedQuestion"}
FIELDS.update({
    "Settlement": (0x2F16720, [
        ("spec", 0x2EBDAD0), ("settleFraction", 0x2EBFD30),
        ("details", 0x2EBC990), ("question", 0x2EC9FE0)]),
    "LinkedQuestion": (0x2F16FA0, [
        ("question", 0x2EC66B0), ("name", 0x2EBC990), ("description", 0x2EBC990)]),
})
# Response, vector entries (first and loop), side array and fee formatter.
EDGES = {
    0x2EF4FBF: 0x2F16720,
    0x2EBDB8A: 0x2F16D90, 0x2ECA0BD: 0x2F16FA0, 0x2EC676A: 0x2F162C0,
    0x2EFED05: 0x2F16A00,
    0x2EC5C3C: 0x2F16B80, 0x2EC5C86: 0x2F16B80,
    0x2EC381C: 0x2F164A0, 0x2EC3866: 0x2F164A0,
    0x2EC922C: 0x2F16170, 0x2EC9276: 0x2F16170,
    0x2EBE1FA: 0x2F01C60, 0x2F01C8C: 0x2F16640, 0x2F01CC1: 0x2F16640,
    0x2EBFDEA: 0x2EDF980,
}


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_object(elf, found):
    table = elf.get_section_by_name(".symtab")
    for sym in table.iter_symbols():
        if not sym["st_size"] or "9serialize17" not in sym.name:
            continue
        for name in FIELDS:
            if f"..wire..{name}$" not in sym.name:
                continue
            section = elf.get_section(sym["st_shndx"])
            body = section.data()
            require(name not in found and section.name == ".text." + sym.name and
                    sym["st_value"] == 0 and sym["st_size"] == len(body), name)
            rels = elf.get_section_by_name(".rela" + section.name)
            require(rels["sh_info"] == sym["st_shndx"], "wrong relocation target")
            entries = []
            for rel in rels.iter_relocations():
                target = table.get_symbol(rel["r_info_sym"])
                entry = dict(offset=rel["r_offset"], kind=rel["r_info_type"],
                             addend=rel["r_addend"], width=4, symbol=target.name)
                if entry["kind"] == 2:
                    sec = elf.get_section(target["st_shndx"])
                    pos, n = target["st_value"], target["st_size"]
                    require(sec.name.startswith(".rodata") and 0 < n <= len(sec.data()) - pos,
                            "unresolved constant")
                    entry["literal"] = sec.data()[pos:pos+n].decode("ascii")
                entries.append(entry)
            found[name] = dict(symbol=sym.name, body=body.hex(), entries=entries)


def build(directory, variant=False):
    crate = HERE
    if variant:
        crate = directory / "variant"
        crate.mkdir()
        for file in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(HERE / file, crate)
        shutil.copytree(HERE / "src", crate / "src")
        lib = crate / "src/lib.rs"
        lib.write_text(lib.read_text().replace("ordered == mask", "self.0 == 0.0"))
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory / "target"), RUSTFLAGS="")
    subprocess.run(BUILD, cwd=crate, env=env, check=True, capture_output=True)
    found = {}
    for path in (directory / "target/release/deps").glob("info_outcomes-*info_outcomes*.rcgu.o"):
        with path.open("rb") as f:
            if f.read(4) == b"\x7fELF":
                read_object(ELFFile(f), found)
    require(found.keys() == FIELDS.keys(), "missing Rust serializer")
    return found


def addr(raw, offset, base):
    return base + offset + 4 + struct.unpack_from("<i", raw, offset)[0]


def check_body(name, obj, raw, data, symbols, destinations):
    start, fields = FIELDS[name]
    body = bytes.fromhex(obj["body"])
    require(len(body) == len(raw), f"{name} extent")
    expected = []
    for key, va in fields:
        expected.extend([(2, key), (4, va)])
    if name == "LinkedQuestion":
        expected.extend([(9, 0x64E0B08), (4, 0x2EF3770), (4, 0x2EF3770)])
    else:
        expected.extend([(2, "}"), (4, 0x2EE9E50), (9, 0x64E0B08), (4, 0x2EF3770)])
    mask, bindings, relocs = set(), [], []
    for row, (kind, ref) in zip(obj["entries"], expected, strict=True):
        off, symbol = row["offset"], row["symbol"]
        require(row["kind"] == kind and row["width"] == 4 and row["addend"] == -4
                and off >= 3 and body[off:off+4] == bytes(4)
                and off not in mask, "invalid ELF relocation")
        mask.update(range(off, off+4))
        dest = addr(raw, off, start)
        if kind == 2:
            require(body[off-3:off] == b"\x48\x8d\x35" and row["literal"] == ref
                    and 0x430400 <= dest <= 0xB9EA40 - len(ref)
                    and data[dest:dest+len(ref)] == ref.encode(), "literal mismatch")
        else:
            require(dest == ref, "wrong call destination")
            if kind == 9:
                require(body[off-2:off] == b"\xff\x15" and "Error6syntax" in symbol, "GOT")
            else:
                role = {0x2EE9E50: "extend_from_slice", 0x2EF3770: "do_reserve_and_handle"}
                require(body[off-1] == 0xE8 and role.get(ref, "serialize_entry") in symbol,
                        "unexpected callee")
        require(symbol and symbols.setdefault(symbol, dest) == dest and
                destinations.setdefault(dest, symbol) == symbol, "non-bijective binding")
        bindings.append(hex(dest))
        relocs.append({k: row[k] for k in ("offset", "kind", "width", "addend")})
    diffs = [i for i, (x, y) in enumerate(zip(body, raw)) if x != y]
    require(set(diffs) <= mask, "non-relocation difference")
    return dict(name=name, start=start, end=start+len(raw), target_sha256=sha(raw),
                source_body_sha256=sha(body), raw_diff_offsets=diffs, non_reloc_diffs=0,
                relocations=relocs, destinations=bindings)


def compare(objects):
    data = (ROOT / NODE).read_bytes()
    require(sha(data) == SHA, "wrong node")
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    require(text["sh_addr"] - text["sh_offset"] == 4096, "text mapping")
    ro = elf.get_section_by_name(".rodata")
    require(ro["sh_addr"] == ro["sh_offset"] == 0x430400 and
            ro["sh_addr"] + ro["sh_size"] == 0xB9EA40, "rodata mapping")
    dyn = elf.get_section_by_name(".rela.dyn").data()
    require([(r, a) for p, r, a in struct.iter_unpack("<QQq", dyn)
             if p == 0x64E0B08] == [(8, 0x5C54800)], "syntax GOT target")
    fdes = eh_frame_records(data)[1]
    starts = {f["start"] for f in fdes}
    for site, callee in EDGES.items():
        off = site - 4096
        require(data[off] in (0xE8, 0xE9) and addr(data, off+1, 4096) == callee
                and callee in starts, f"edge {site:#x}")
    records, symbols, destinations = [], {}, {}
    witnesses = []
    bodies = b""
    for name, (start, _) in FIELDS.items():
        fde, = [f for f in fdes if f["start"] == start]
        raw = data[start-4096:fde["end"]-4096]
        obj = objects[name]
        result = check_body(name, obj, raw, data, symbols, destinations)
        result.update(fde=fde["fde"])
        if name in WITNESSES:
            witnesses.append(result)
        else:
            result.update(source_offset=len(bodies))
            records.append(result)
            bodies += bytes.fromhex(obj["body"])
        # Reject a changed instruction, a redirected call, and a same-size wrong key.
        for pos in (0, obj["entries"][1]["offset"], None):
            bad = bytearray(raw)
            test = obj
            if pos is None:
                test = json.loads(json.dumps(obj))
                e = test["entries"][0]
                e["literal"] = e["literal"].upper()
            else:
                bad[pos] ^= 1
            try:
                check_body(name, test, bad, data, {}, {})
            except ValueError:
                continue
            raise ValueError("missed corruption")
        print("witness" if name in WITNESSES else "window", name, hex(start), len(raw), "bytes,", len(result["raw_diff_offsets"]),
              "raw differences,", len(result["relocations"]), "relocations, 0 other differences")
    require(set(destinations) - {0x64E0B08} <= starts | {x for x in destinations if x < 0xB9EA40},
            "call outside FDE starts")
    require(objects["Outcome"]["symbol"] != objects["Spec"]["symbol"], "merged types")
    require(records[1]["destinations"] == records[2]["destinations"], "spec binding drift")
    print(len(symbols), "unique bindings, GOT, literals, caller edges and corruption controls OK")
    return dict(work_item=HERE.name, component="info-api", target=NODE, sha256=SHA,
                build=BUILD, objects=objects, records=records, witnesses=witnesses), bodies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    saved = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_221_0104)
    print(HERE.name, NODE, SHA)
    if args.rebuild:
        print(" ".join(BUILD))
        work = ROOT / "work"
        work.mkdir(exist_ok=True)
        for _ in range(2):
            with tempfile.TemporaryDirectory(dir=work) as tmp:
                objects = build(Path(tmp))
                require(objects == saved["objects"], "Rust object drift")
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            variant = build(Path(tmp), variant=True)
            sizes = {n: len(bytes.fromhex(v["body"])) for n, v in sorted(variant.items())}
            require(all(sizes[n] != len(bytes.fromhex(objects[n]["body"])) for n in FIELDS if n not in WITNESSES),
                    "signed-zero variant survived")
            print("Two clean rebuilds agree. Rejected numeric-zero variant sizes", sizes)
    records, bodies = compare(saved["objects"])
    require(records == saved and bodies == (HERE / "bodies.bin").read_bytes(), "packet drift")


if __name__ == "__main__":
    main()
