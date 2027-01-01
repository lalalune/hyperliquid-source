"""RE-007 static comparison of node #115 0x448b970 (is a per-asset user entry at its default:
two zero fields and leverage equal to the perp default) with a clean-room rebuild in
src/node115-risk-leverage-default.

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
CRATE = "src/node115-risk-leverage-default"
SOURCES = [CRATE + p for p in ("/Cargo.toml", "/Cargo.lock", "/src/main.rs")]
BUILD = ["cargo", "+1.95.0", "build", "-q", "--release", "--locked", "--offline", "--bin", "leverage_default"]
SYMBOL = "leverage_default::AssetEntry::is_default"
START, END = 0x448b970, 0x448b9cd
ID = "node115-risk-leverage-default-448b970"
ROLE = ("Per-asset user entry is default: fields +0x10 and +0x30 zero and the two-variant leverage at +0 equal "
        "to the perp default leverage (0x420adb0)")
TARGET_DIRECT = [(0x448b997, 0x420adb0, "PerpMeta default leverage (assets lane window), sret out, asset, meta")]
TARGET_GOT = []
TARGET_LOCATIONS = []
CALL = 39  # offset of the only call, whose operand is the only relocation field
NOTE = ("All bytes outside the call operand agree. The comparison is inlined by LLVM from a closure: written "
        "directly, MIR inlining merges it earlier and the variant test becomes test and not, 92 bytes.")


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


def compare(code, target):
    """Whether both bodies have one length and agree outside the operand of the call."""
    return len(code) == len(target) == END - START and TARGET_DIRECT[0][0] - START == CALL and all(
        a == b for at, (a, b) in enumerate(zip(code, target)) if not CALL < at <= CALL + 4)


def build():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        subprocess.run(BUILD, cwd=ROOT / CRATE, env=env, check=True, capture_output=True)
        exe = Path(tmp) / "release" / "leverage_default"
        blob = exe.read_bytes()
        syms = subprocess.check_output(["readelf", "-Ws", "-C", str(exe)], text=True)
        rows = [line.split(None, 7) for line in syms.splitlines() if line.rstrip().endswith(" " + SYMBOL)]
        require(len(rows) == 1 and rows[0][3] == "FUNC", "one built is_default")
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
    require(compare(code, target), "complete body")
    require(bcalls == ["leverage_default::default_leverage"], "one call")
    record = dict(id=ID, component="risk", role=ROLE, function=SYMBOL, start=START, end=END, fde=fde,
                  file_offset=START + delta, source_offset=0, built_bytes=len(code), target_fde_bytes=END - START,
                  source_body_sha256=digest(code), target_body_sha256=digest(target), status="relocation-qualified",
                  relocations=[dict(offset=CALL + 1, width=4, kind=4, addend=-4, symbol=bcalls[0],
                                    resolved=tcalls[0]["dest"])], target_calls=tcalls, target_locations=locations, build_calls=bcalls, note=NOTE)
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
    field, = rec["relocations"]
    require((field["offset"], field["width"], field["resolved"]) == (CALL + 1, 4, hex(TARGET_DIRECT[0][1])),
            "call operand")
    require(compare(code, target) and rec["status"] == "relocation-qualified", "complete body")
    for at in range(len(code)):
        changed = code[:at] + bytes([code[at] ^ 1]) + code[at + 1:]
        require(compare(changed, target) == (CALL < at <= CALL + 4), f"changed byte {at}")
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
        text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
        if args.write:
            (HERE / "bodies.bin").write_bytes(code)
            (HERE / "records.json").write_text(text)
        require((HERE / "bodies.bin").read_bytes() == code, "bodies.bin drift")
        require((HERE / "records.json").read_text() == text, "records.json drift")
    rec = check_committed()
    direct = [c["dest"] for c in rec["target_calls"] if "slot" not in c]
    print("%s %s %#x..%#x: target FDE %d B, built %s %d B, all bytes outside one call operand agree; "
          "target direct calls %s; build calls %s%s" % (
              HERE.name, SHA, rec["start"], rec["end"], rec["target_fde_bytes"], rec["function"],
              rec["built_bytes"], direct, rec["build_calls"],
              ", rebuilt twice identical" if args.write or args.rebuild else ""))
