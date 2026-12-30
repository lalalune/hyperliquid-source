"""RE-007 static relocation-qualified comparison of node #115 0x44831a0 (per-user position leverage
update and margin aggregate move) with a clean-room rebuild in src/node115-risk-leverage-update.

Reads the captured binary as data only and never runs it. Needs cargo/rustc 1.95.0 and binutils.
Usage: python3 verify.py            check the committed bodies.bin and records.json
       python3 verify.py --rebuild  also rebuild twice and require the committed files
       python3 verify.py --write    rebuild and rewrite bodies.bin and records.json
"""
import argparse
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "src/node115-risk-leverage-update"
SOURCES = [CRATE + p for p in ("/Cargo.toml", "/Cargo.lock", "/l1/Cargo.toml", "/l1/src/lib.rs",
                               "/l1/src/qtys/mod.rs", "/l1/src/qtys/impl_sz.rs", "/l1/src/qtys/impl_ntl.rs",
                               "/sink/Cargo.toml", "/sink/src/lib.rs", "/bin/Cargo.toml", "/bin/src/main.rs")]
BUILD = ["cargo", "+1.95.0", "rustc", "-q", "--release", "--locked", "--offline",
         "-p", "leverage_update_l1", "--", "--emit=obj"]
SYMBOL = "leverage_update_l1::update_leverage"
START, END = 0x44831a0, 0x44834f3
ID = "node115-risk-leverage-update-44831a0"
ROLE = ("Per-user position leverage update: look up the user (20-byte key) and the asset position, return when "
        "the leverage is unchanged, otherwise store it and move the margin aggregate of the user from old to new "
        "margin (saturating, reported)")
TARGET_DIRECT = [(0x44831b8, 0x4717860, "IndexMap<[u8; 20], _>::get_mut (user map), registered vendored window"),
                 (0x4483205, 0x47172c0, "IndexMap::hash for a u64 key, registered vendored window"),
                 (0x4483215, 0x3ed2d10, "IndexMapCore<u64, _>::get_index_of (position map), registered vendored window")]
TARGET_GOT = [(0x44833ee, 0x4524e40), (0x4483433, 0x4524e40), (0x4483465, 0x4524e40), (0x44834b4, 0x4524e40),
              (0x44834ed, 0x1680cbf)]
TARGET_LOCATIONS = [(0x44833e5, ["l1/src/qtys/impl_ntl.rs", 26, 1]), (0x448342a, ["l1/src/qtys/mod.rs", 833, 1]),
                    (0x4483449, ["l1/src/qtys/impl_sz.rs", 9, 1]), (0x4483498, ["l1/src/qtys/impl_sz.rs", 9, 1]),
                    (0x44834dd, ["/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs", 820, 30])]
RELOC_WIDTHS = {2: 4, 4: 4, 9: 4, 42: 4}
NOTE = ("Relocation-qualified whole-FDE match (851/851 B, 13 ELF relocations = 52 B, 799/799 non-relocation "
        "bytes equal, 0 non-relocation differences). Target keeps IndexMap::get_mut inlined while keeping "
        "IndexMap::hash (0x47172c0) and IndexMapCore::get_index_of (0x3ed2d10) out of line via sibling "
        "entry()/raw_entry_v1() callers under codegen-units=1.")


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def elf_sections_full(blob: bytes):
    shoff, = struct.unpack_from("<Q", blob, 0x28)
    entsize, count, strndx = struct.unpack_from("<HHH", blob, 0x3A)
    rows = []
    for i in range(count):
        name, kind, flags, addr, off, size, link, info, _align, _ent = struct.unpack_from(
            "<IIQQQQIIQQ", blob, shoff + i * entsize)
        rows.append({"name_off": name, "type": kind, "flags": flags, "addr": addr,
                     "offset": off, "size": size, "link": link, "info": info})
    strtab = rows[strndx]
    for row in rows:
        start = strtab["offset"] + row["name_off"]
        row["name"] = blob[start:blob.index(b"\0", start)].decode()
    return rows


def target_image():
    image = (ROOT / NODE).read_bytes()
    require(digest(image) == SHA, "wrong target")
    secs = {s["name"]: s for s in sections(image)}
    rela = secs[".rela.dyn"]
    dyn = {addr: value for addr, kind, value in struct.iter_unpack(
        "<QQq", image[rela["offset"]:rela["offset"] + rela["size"]]) if kind == 8}

    def read_va(va, n):
        for s in secs.values():
            if s["address"] and s["address"] <= va < s["address"] + s["size"] and s["name"] != ".bss":
                pos = s["offset"] + va - s["address"]
                return image[pos:pos + n]
        raise ValueError(f"unmapped {va:#x}")

    return image, secs, dyn, read_va


def decode_target(image, secs, dyn, read_va):
    all_fdes = eh_frame_records(image)[1]
    fdes = [r for r in all_fdes if r["start"] == START]
    require(len(fdes) == 1 and fdes[0]["end"] == END, "FDE bounds")
    text = secs[".text"]
    delta = text["offset"] - text["address"]
    target = image[START + delta:END + delta]

    calls = []
    for site, dest, role in TARGET_DIRECT:
        pos = site - START
        require(target[pos] == 0xE8, f"direct call {site:#x}")
        rel, = struct.unpack_from("<i", target, pos + 1)
        require(site + 5 + rel == dest, f"direct dest {site:#x}")
        calls.append(dict(site=hex(site), dest=hex(dest), role=role))
    for site, dest in TARGET_GOT:
        pos = site - START
        require(target[pos:pos + 2] == b"\xff\x15", f"GOT call {site:#x}")
        rel, = struct.unpack_from("<i", target, pos + 2)
        slot = site + 6 + rel
        require(dyn.get(slot) == dest, f"GOT slot {site:#x} -> {slot:#x}")
        calls.append(dict(site=hex(site), slot=hex(slot), dest=hex(dest)))

    locations = []
    for site, want in TARGET_LOCATIONS:
        pos = site - START
        require(target[pos:pos + 3] in (b"\x48\x8d\x35", b"\x48\x8d\x05"), f"location lea {site:#x}")
        rel, = struct.unpack_from("<i", target, pos + 3)
        va = site + 7 + rel
        length, line, col = struct.unpack_from("<QII", read_va(va, 24), 8)
        path = read_va(dyn[va], length).decode()
        require([path, line, col] == want, f"location {site:#x}")
        locations.append(dict(site=hex(site), va=hex(va), file=path, line=line, col=col))
    return fdes[0], delta, target, calls, locations


def extract_obj_function(obj: bytes):
    secs = elf_sections_full(obj)
    symtab = next(s for s in secs if s["type"] == 2)
    strtab = secs[symtab["link"]]
    syms = []
    for pos in range(symtab["offset"], symtab["offset"] + symtab["size"], 24):
        name, info, _other, shndx, value, size = struct.unpack_from("<IBBHQQ", obj, pos)
        start = strtab["offset"] + name
        syms.append((obj[start:obj.index(b"\0", start)].decode(), info, shndx, value, size))
    relas = {}
    for sec in secs:
        if sec["type"] != 4:
            continue
        entries = []
        for pos in range(sec["offset"], sec["offset"] + sec["size"], 24):
            off, rinfo, addend = struct.unpack_from("<QQq", obj, pos)
            rtype = rinfo & 0xFFFFFFFF
            sym = syms[rinfo >> 32][0]
            entries.append((off, rtype, addend, sym))
        relas[sec["info"]] = entries

    hits = []
    for name, info, shndx, value, size in syms:
        if (info & 0xF) == 2 and "update_leverage" in name and "leverage_update_l1" in name and size > 0:
            hits.append((name, shndx, value, size))
    require(len(hits) == 1, f"expected one update_leverage symbol, got {hits}")
    sym_name, shndx, value, size = hits[0]
    sec = secs[shndx]
    code = obj[sec["offset"] + value:sec["offset"] + value + size]
    fields = []
    for off, rtype, addend, rsym in sorted(relas.get(shndx, [])):
        if value <= off < value + size:
            require(rtype in RELOC_WIDTHS, f"unsupported relocation type {rtype}")
            fields.append({
                "offset": off - value,
                "width": RELOC_WIDTHS[rtype],
                "kind": rtype,
                "addend": addend,
                "symbol": rsym,
            })
    return sym_name, code, fields


def build():
    with tempfile.TemporaryDirectory(prefix="node115-lev-") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        subprocess.run(BUILD, cwd=ROOT / CRATE, env=env, check=True, capture_output=True)
        objs = sorted((Path(tmp) / "release" / "deps").glob("leverage_update_l1-*.o"))
        require(len(objs) == 1, f"expected one object, found {objs}")
        return extract_obj_function(objs[0].read_bytes())


def run_negative_controls(code: bytes, target: bytes, relocs: list[dict], target_full: bytes, start_off: int):
    # 1) 1-byte flip at a non-relocation offset must fail to qualify
    masked = set()
    for r in relocs:
        for i in range(r["offset"], r["offset"] + r["width"]):
            masked.add(i)
    free_idx = next(i for i in range(len(code)) if i not in masked)
    flipped = bytearray(code)
    flipped[free_idx] ^= 0x01
    c1 = compare(bytes(flipped), target, relocs)
    require(not c1["relocation_qualified"], "control 1 (free-byte flip) unexpectedly qualified")

    # 2) 1-byte shifted target window must fail to qualify
    shifted_target = target_full[start_off + 1:start_off + 1 + len(target)]
    c2 = compare(code, shifted_target, relocs)
    require(not c2["relocation_qualified"], "control 2 (shifted window) unexpectedly qualified")

    # 3) Empty relocation list must fail raw equality / qualification
    c3 = compare(code, target, [])
    require(not c3["relocation_qualified"], "control 3 (empty relocations) unexpectedly qualified")
    return {"free_byte_flip_offset": free_idx, "controls_rejected": 3}


def measure():
    image, secs, dyn, read_va = target_image()
    fde, delta, target, tcalls, locations = decode_target(image, secs, dyn, read_va)
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("LLVM version: 22.1.2" in version and "host: x86_64-unknown-linux-gnu" in version, "compiler")
    first = build()
    require(first == build(), "rebuild drift")
    sym_name, code, relocs = first
    require(len(code) == END - START, f"extent mismatch: built {len(code)} vs target {END - START}")
    cmp_res = compare(code, target, relocs)
    require(cmp_res["relocation_qualified"], f"not relocation-qualified: {cmp_res}")
    require(cmp_res["non_relocation_difference_offsets"] == [], "unexpected non-relocation diffs")
    controls = run_negative_controls(code, target, relocs, image, START + delta)
    record = dict(
        id=ID, component="risk", role=ROLE, function=SYMBOL, symbol=sym_name,
        start=START, end=END, fde=fde, file_offset=START + delta, source_offset=0,
        built_bytes=len(code), target_fde_bytes=END - START,
        source_body_sha256=digest(code), target_body_sha256=digest(target),
        status="relocation-qualified", relocation_qualified=True,
        raw_equal_bytes=cmp_res["raw_equal_bytes"],
        non_relocation_bytes=cmp_res["non_relocation_bytes"],
        equal_non_relocation_bytes=cmp_res["equal_non_relocation_bytes"],
        relocation_bytes=cmp_res["relocation_bytes"],
        relocations=relocs, target_calls=tcalls, target_locations=locations,
        negative_controls=controls, note=NOTE,
    )
    doc = dict(work_item=HERE.name, target=NODE, target_sha256=SHA, component="risk", crate=CRATE,
               compiler=version, build=BUILD + ["(cwd " + CRATE + ", CARGO_TARGET_DIR=TMPDIR)"],
               sources={p: digest((ROOT / p).read_bytes()) for p in SOURCES}, records=[record])
    return code, doc


def check_committed():
    image, secs, dyn, read_va = target_image()
    fde, delta, target, tcalls, locations = decode_target(image, secs, dyn, read_va)
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304)
    rec, = doc["records"]
    require(doc["target_sha256"] == SHA and (rec["id"], rec["start"], rec["end"]) == (ID, START, END), "identity")
    code = (HERE / "bodies.bin").read_bytes()
    require(len(code) == rec["built_bytes"] == rec["target_fde_bytes"] == END - START, "body size")
    require(digest(code) == rec["source_body_sha256"], "body digest")
    require(digest(target) == rec["target_body_sha256"], "target digest")
    require(rec["relocations"] is not None and rec["status"] == "relocation-qualified", "status")
    cmp_res = compare(code, target, rec["relocations"])
    require(cmp_res["relocation_qualified"], "relocation comparison failed")
    require(cmp_res["non_relocation_difference_offsets"] == [], "non-relocation diffs")
    controls = run_negative_controls(code, target, rec["relocations"], image, START + delta)
    require(controls["controls_rejected"] == 3, "negative controls")
    require(rec["target_calls"] == tcalls and rec["target_locations"] == locations, "target decode")
    for name, want in doc["sources"].items():
        require(digest((ROOT / name).read_bytes()) == want, f"source digest {name}")
    return rec


def check_rebuilt(code, doc):
    require((HERE / "bodies.bin").read_bytes() == code, "bodies.bin drift")
    committed_text = (HERE / "records.json").read_text()
    committed = json.loads(committed_text)
    replay = json.loads(json.dumps(doc))
    # Cargo's source-path-dependent crate identity changes this function's
    # legacy Rust disambiguator. Keep its full name and every other field exact;
    # relocation symbols and body bytes are never normalized.
    symbol_pattern = r"_ZN18leverage_update_l115update_leverage17h[0-9a-f]{16}E"
    for record in (committed["records"][0], replay["records"][0]):
        require(re.fullmatch(symbol_pattern, record["symbol"]) is not None, "function symbol drift")
    replay["records"][0]["symbol"] = committed["records"][0]["symbol"]
    require(committed_text == json.dumps(replay, indent=2) + "\n", "records.json drift")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    if args.write or args.rebuild:
        code, doc = measure()
        text = json.dumps(doc, indent=2) + "\n"
        if args.write:
            (HERE / "bodies.bin").write_bytes(code)
            (HERE / "records.json").write_text(text)
        check_rebuilt(code, doc)
    rec = check_committed()
    print("%s %s %#x..%#x: relocation-qualified %d/%d B (%d relocs = %d B, %d/%d non-reloc equal, "
          "0 diffs, 3/3 negative controls rejected)%s" % (
              HERE.name, SHA, rec["start"], rec["end"], rec["built_bytes"], rec["target_fde_bytes"],
              len(rec["relocations"]), rec["relocation_bytes"],
              rec["equal_non_relocation_bytes"], rec["non_relocation_bytes"],
              ", rebuilt twice identical" if args.write or args.rebuild else ""))
