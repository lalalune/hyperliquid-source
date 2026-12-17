"""RE-007 static comparison of node #115 0x44831a0 (per-user position leverage update and margin
aggregate move) with a clean-room rebuild in src/node115-risk-leverage-update.

Reads the captured binary as data only and never runs it. Needs cargo/rustc 1.95.0 and binutils.
Usage: python3 verify.py            check the committed bodies.bin and records.json
       python3 verify.py --rebuild  also rebuild twice and require the committed files
       python3 verify.py --write    rebuild and rewrite bodies.bin and records.json
"""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require
from elf_index import sections
from fde_extents import eh_frame_records

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "src/node115-risk-leverage-update"
SOURCES = [CRATE + p for p in ("/Cargo.toml", "/Cargo.lock", "/l1/Cargo.toml", "/l1/src/lib.rs",
                               "/l1/src/qtys/mod.rs", "/l1/src/qtys/impl_sz.rs", "/l1/src/qtys/impl_ntl.rs",
                               "/sink/Cargo.toml", "/sink/src/lib.rs", "/bin/Cargo.toml", "/bin/src/main.rs")]
BUILD = ["cargo", "+1.95.0", "build", "-q", "--release", "--locked", "--offline", "--bin", "recon"]
SYMBOL = "leverage_update_l1::update_leverage"
START, END = 0x44831a0, 0x44834f3
ID = "node115-risk-leverage-update-44831a0"
ROLE = ("Per-user position leverage update: look up the user (20-byte key) and the asset position, return when "
        "the leverage is unchanged, otherwise store it and move the margin aggregate of the user from old to new "
        "margin (saturating, reported) (extent mismatch: built size differs from 851 B)")
TARGET_DIRECT = [(0x44831b8, 0x4717860, "IndexMap<[u8; 20], _>::get_mut (user map), registered vendored window"),
                 (0x4483205, 0x47172c0, "RandomState hash_one for a u64 key, registered vendored window"),
                 (0x4483215, 0x3ed2d10, "IndexMapCore<u64, _>::get_index_of (position map), registered vendored window")]
TARGET_GOT = [(0x44833ee, 0x4524e40), (0x4483433, 0x4524e40), (0x4483465, 0x4524e40), (0x44834b4, 0x4524e40),
              (0x44834ed, 0x1680cbf)]
TARGET_LOCATIONS = [(0x44833e5, ["l1/src/qtys/impl_ntl.rs", 26, 1]), (0x448342a, ["l1/src/qtys/mod.rs", 833, 1]),
                    (0x4483449, ["l1/src/qtys/impl_sz.rs", 9, 1]), (0x4483498, ["l1/src/qtys/impl_sz.rs", 9, 1]),
                    (0x44834dd, ["/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs", 820, 30])]
NOTE = ("Target keeps IndexMap::get_index_of inlined but calls the u64 hash_one 0x47172c0 (371 B, about ten "
        "direct callers) and the core lookup 0x3ed2d10 (244 B, six callers) out of line. This small harness "
        "calls the core lookup (a 244 B instance, same size) but inlines the SipHash finish of hash_one and calls "
        "only <u64 as Hash>::hash, so the extents differ. Extent mismatch only: no byte comparison or credit.")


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
    fdes = eh_frame_records(image)[1]
    fde, = [r for r in fdes if r["start"] == START]
    require(fde["end"] == END, "target FDE")
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    body = image[START + delta:END + delta]
    calls = []
    for at, dest, role in TARGET_DIRECT:
        off = at - START
        require(body[off] == 0xE8, f"direct call at {at:#x}")
        require(at + 5 + struct.unpack_from("<i", body, off + 1)[0] == dest, f"call target {dest:#x}")
        require(any(r["start"] == dest for r in fdes), "callee FDE")
        calls.append(dict(at=hex(at), dest=hex(dest), role=role))
    for at, dest in TARGET_GOT:
        off = at - START
        require(body[off:off + 2] == bytes([0xFF, 0x15]), f"GOT call at {at:#x}")
        slot = at + 6 + struct.unpack_from("<i", body, off + 2)[0]
        require(dyn.get(slot) == dest, f"GOT slot {slot:#x}")
        calls.append(dict(at=hex(at), slot=hex(slot), dest=hex(dest)))
    locations = []
    for at, want in TARGET_LOCATIONS:
        off = at - START
        require(body[off] in (0x48, 0x4C) and body[off + 1] == 0x8D, f"lea at {at:#x}")
        loc = at + 7 + struct.unpack_from("<i", body, off + 3)[0]
        ln, line, col = struct.unpack_from("<QII", read_va(loc, 24), 8)
        where = [read_va(dyn[loc], ln).decode(), line, col]
        require(where == want, f"location at {at:#x}: {where}")
        locations.append(dict(at=hex(at), location=where))
    return fde, delta, body, calls, locations


def build():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        subprocess.run(BUILD, cwd=ROOT / CRATE, env=env, check=True, capture_output=True)
        exe = Path(tmp) / "release" / "recon"
        blob = exe.read_bytes()
        syms = subprocess.check_output(["readelf", "-Ws", "-C", str(exe)], text=True)
        rows = [line.split(None, 7) for line in syms.splitlines() if line.rstrip().endswith(" " + SYMBOL)]
        require(len(rows) == 1 and rows[0][3] == "FUNC", "one built update_leverage")
        addr, size = int(rows[0][1], 16), int(rows[0][2])
        text = {s["name"]: s for s in sections(blob)}[".text"]
        start = addr - text["address"] + text["offset"]
        code = blob[start:start + size]
        dis = subprocess.check_output(["objdump", "-d", "-C", "--no-show-raw-insn", "-M", "intel",
                                       f"--start-address={addr:#x}", f"--stop-address={addr + size:#x}", str(exe)],
                                      text=True)
        calls = []
        for line in dis.splitlines():
            parts = line.split("\t")
            if len(parts) > 1 and parts[1].startswith("call"):
                tail = parts[1][4:].strip()
                if "rip" in tail:
                    calls.append("GOT")
                else:
                    calls.append(tail.split("<", 1)[1].rsplit(">", 1)[0].split("+")[0])
    return code, calls


def measure():
    image, secs, dyn, read_va = target_image()
    fde, delta, target, tcalls, locations = decode_target(image, secs, dyn, read_va)
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("LLVM version: 22.1.2" in version and "host: x86_64-unknown-linux-gnu" in version, "compiler")
    first = build()
    require(first == build(), "rebuild drift")
    code, bcalls = first
    require(len(code) != END - START, "extent mismatch expected")
    record = dict(id=ID, component="risk", role=ROLE, function=SYMBOL, start=START, end=END, fde=fde,
                  file_offset=START + delta, source_offset=0, built_bytes=len(code), target_fde_bytes=END - START,
                  source_body_sha256=digest(code), target_body_sha256=digest(target), status="unmatched-extent",
                  relocations=None, target_calls=tcalls, target_locations=locations, build_calls=bcalls, note=NOTE)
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
    require(len(code) == rec["built_bytes"] and digest(code) == rec["source_body_sha256"], "body digest")
    require(digest(target) == rec["target_body_sha256"], "target digest")
    require(rec["relocations"] is None and rec["status"] == "unmatched-extent", "no credit")
    require(rec["built_bytes"] != rec["target_fde_bytes"] == END - START, "extent mismatch")
    require(rec["target_calls"] == tcalls and rec["target_locations"] == locations, "target decode")
    for name, want in doc["sources"].items():
        require(digest((ROOT / name).read_bytes()) == want, f"source digest {name}")
    return rec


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
        require((HERE / "bodies.bin").read_bytes() == code, "bodies.bin drift")
        require((HERE / "records.json").read_text() == text, "records.json drift")
    rec = check_committed()
    direct = [c["dest"] for c in rec["target_calls"] if "slot" not in c]
    print("%s %s %#x..%#x: extent mismatch, target FDE %d B, built %s %d B; target direct calls %s; "
          "build calls %s; no byte comparison or credit%s" % (
              HERE.name, SHA, rec["start"], rec["end"], rec["target_fde_bytes"], rec["function"],
              rec["built_bytes"], direct, rec["build_calls"],
              ", rebuilt twice identical" if args.write or args.rebuild else ""))
