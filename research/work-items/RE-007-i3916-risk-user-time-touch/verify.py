"""RE-007 (#3916) static relocation-qualified comparison of node #115 0x447ebf0 (set the time of
every user record named by a consumed BTreeSet of 20-byte keys) with a clean-room rebuild in
src/node115-risk-user-time-touch. Adapted from RE-007-i3916-risk-side-margin-swap/verify.py.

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
CRATE = "src/node115-risk-user-time-touch"
SOURCES = [CRATE + p for p in ("/Cargo.toml", "/Cargo.lock", "/l1/Cargo.toml", "/l1/src/lib.rs",
                               "/bin/Cargo.toml", "/bin/src/main.rs")]
BUILD = ["cargo", "+1.95.0", "build", "-q", "--release", "--locked", "--offline", "-p", "user_time_l1"]
SYMBOL = "user_time_l1::Holder::touch"
START, END = 0x447ebf0, 0x447ede4
ID = "node115-risk-user-time-touch-447ebf0"
ROLE = ("Set the time of every user record named by a consumed BTreeSet of 20-byte users: IndexMap entry "
        "or_default per user, then the 12-byte time at record +0x68")
TARGET_DIRECT = [(0x447ec86, 0x39094e0, "btree map IntoIter::dying_next, registered rust-alloc window"),
                 (0x447ecca, 0x4717440, "IndexMap::hash for a 20-byte key (RandomState), registered window"),
                 (0x447ed09, 0x3ee6740, "hashbrown RawTable::find, registered vendored window"),
                 (0x447ed5f, 0x4717ed0, "indexmap Entry::or_default, registered vendored window"),
                 (0x447ed86, 0x39094e0, "btree map IntoIter::dying_next (drop of the rest)"),
                 (0x447edc6, 0x39094e0, "btree map IntoIter::dying_next (cleanup drop)"),
                 (0x447edd9, 0x63f0a50, "_Unwind_Resume")]
TARGET_GOT = [(0x447edde, 0x1680cab)]
TARGET_LOCATIONS = []
RELOC_WIDTHS = {2: 4, 4: 4, 9: 4, 42: 4}
NOTE = ("Relocation-qualified whole-FDE match. Built with 4 codegen units; the harness adds one more "
        "or_default user and one get user. The loop is written as into_iter().for_each.")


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
        if (info & 0xF) == 2 and "5touch" in name and "user_time_l1" in name and size > 0:
            hits.append((name, shndx, value, size))
    require(len(hits) == 1, f"expected one touch symbol, got {hits}")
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
    with tempfile.TemporaryDirectory(prefix="node115-sms-") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        subprocess.run(BUILD, cwd=ROOT / CRATE, env=env, check=True, capture_output=True)
        rlibs = sorted((Path(tmp) / "release" / "deps").glob("libuser_time_l1-*.rlib"))
        require(len(rlibs) == 1, f"expected one rlib, found {rlibs}")
        members = Path(tmp) / "members"
        members.mkdir()
        subprocess.run(["ar", "x", str(rlibs[0].resolve())], cwd=members, check=True)
        found = []
        for obj in sorted(members.glob("*.o")):
            try:
                found.append(extract_obj_function(obj.read_bytes()))
            except (ValueError, StopIteration):
                continue
        require(len(found) == 1, f"expected one object defining the symbol, found {len(found)}")
        return found[0]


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
    doc = json.loads((HERE / "records.json").read_text())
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


def check_local_callees(reference, rebuilt):
    # Six calls to four monomorphizations in this object. Cargo's local
    # path identities change both the legacy Rust hash and LLVM suffix.
    # Require identical mangled paths and suffix forms at each call. The
    # three calls to dying_next must still name the same symbol.
    local = (151, 219, 282, 368, 407, 471)
    pattern = re.compile(r"(_ZN.+)17h[0-9a-f]{16}E(\.llvm\.[0-9]{1,20})?")
    require(len(reference) == len(rebuilt) == 8, "relocation count drift")
    seen = {}
    for offset, old, new in zip(local, reference, rebuilt):
        require(old["offset"] == new["offset"] == offset, "local call offset drift")
        expected = pattern.fullmatch(old["symbol"])
        found = pattern.fullmatch(new["symbol"])
        require(expected and found and expected[1] == found[1]
                and bool(expected[2]) == bool(found[2]), f"callee drift at {offset}")
        require(seen.setdefault(old["symbol"], new["symbol"]) == new["symbol"],
                f"inconsistent callee at {offset}")
        new["symbol"] = old["symbol"]


def check_rebuilt(code, doc):
    require((HERE / "bodies.bin").read_bytes() == code, "bodies.bin drift")
    committed_text = (HERE / "records.json").read_text()
    committed = json.loads(committed_text)
    replay = json.loads(json.dumps(doc))
    # Compare a copy only. Both raw builds above must still agree before
    # checking the path-dependent identities against the archived build.
    symbol_pattern = r"_ZN12user_time_l16Holder5touch17h[0-9a-f]{16}E"
    for record in (committed["records"][0], replay["records"][0]):
        require(re.fullmatch(symbol_pattern, record["symbol"]) is not None, "function symbol drift")
    replay["records"][0]["symbol"] = committed["records"][0]["symbol"]
    check_local_callees(committed["records"][0]["relocations"], replay["records"][0]["relocations"])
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
