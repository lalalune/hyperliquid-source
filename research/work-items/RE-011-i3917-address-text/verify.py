"""Rebuild the node 115 reader of an address text and compare it with every field checked."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, load_registry, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["-Csave-temps", "-Cllvm-args=-import-instr-limit=100",
         "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
STEP = 0x150D640
ROLE = "17address_from_text17h"
PC32, PLT, GOT = 2, 4, 9
HEX_NEXT, FORMAT = (0x64E0B90, 0x5C4DAB0), (0x64DF6E8, 0x141E3A0)
SHORT, LEAD, INVALID, PIECES, PREFIX = 0x465C77, 0x465C47, 0x465C38, 0x43B857, 0x9400AC
LIMITED, MSG_STR, MSG_STRING, FROM_HEX = 0x14CE760, 0x14CBE40, 0x14CBDD0, 0x14CCAB0
# Constants whose bytes are compared with the target.
TEXTS = {SHORT: b"string too short to be Address", INVALID: b"invalid Address", PREFIX: b"0x",
         LEAD: b"leading characters of Address string must be '0'", PIECES: b"\xc0\0"}
# Ordered fields: type, address of the named object (or GOT slot and its
# value), symbol fragment. Reviewed in the target disassembly. Every addend is -4.
FIELDS = [
    (PC32, PREFIX, "anon."),
    (GOT, HEX_NEXT, "rustc_hex..FromHexIter"),
    (GOT, HEX_NEXT, "rustc_hex..FromHexIter"),
    (PC32, INVALID, "anon."),
    (PLT, MSG_STR, "6anyhow5error"),
    (PC32, SHORT, "anon."),
    (PC32, LIMITED, "limited_display..LimitedDisplay"),
    (PC32, PIECES, "anon."),
    (PC32, LEAD, "anon."),
    (PC32, LIMITED, "limited_display..LimitedDisplay"),
    (PC32, PIECES, "anon."),
    (GOT, FORMAT, "3fmt6format12format_inner"),
    (PLT, MSG_STRING, "6anyhow5error"),
    (PLT, FROM_HEX, "core..convert..From"),
]
CALLEES = sorted({HEX_NEXT[1], FORMAT[1], LIMITED, MSG_STR, MSG_STRING, FROM_HEX})


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


def build(tmp):
    env = dict(os.environ, CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release",
                    "--lib", "--target-dir", str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    objects, constants = {}, {}
    for path in (tmp / "release/deps").glob("*.rcgu.o"):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        secs, data = sections(raw), tables(raw)
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
        strings = data[".strtab"]

        def symbol(index):
            at, _, _, sec, value, _ = syms[index]
            name = strings[at:strings.index(b"\0", at)].decode()
            require(value == 0, "nonzero symbol offset")
            return name or secs[sec]["name"].removeprefix(".text.")

        # Private constants: each has a section of its own.
        for at, info, _, sec, value, _ in syms:
            name = strings[at:strings.index(b"\0", at)].decode()
            if 0 < sec < len(secs) and value == 0 and "anon." in (name or secs[sec]["name"]):
                constants[name or secs[sec]["name"]] = data[secs[sec]["name"]]
        if not path.name.startswith("address_text.address_text."):
            continue
        for at, info, _, sec, value, _ in syms:
            name = strings[at:strings.index(b"\0", at)].decode()
            if info & 15 != 2 or not sec or ROLE not in name:
                continue
            section = secs[sec]["name"]
            require(value == 0 and section == ".text." + name, "function symbol inside a section")
            require(name not in objects, "duplicate definition")
            objects[name] = (data[section], sorted(
                (off, info & 0xFFFFFFFF, add, symbol(info >> 32))
                for off, info, add in struct.iter_unpack("<QQq", data.get(".rela" + section, b""))))
    return objects, constants


def destination(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def validate(code, start, body, rows):
    require(len(code) == len(body), "extent")
    require(len(rows) == len(FIELDS), "missing or extra field")
    for row, (kind, at, _) in zip(rows, FIELDS):
        off = row["offset"]
        require((row["kind"], row["addend"]) == (kind, -4), "RELA type")
        require(body[off:off+4] == bytes(4), "placed operand")
        if kind == PLT:
            require(body[off-1] == code[off-1] == 0xE8, "expected direct call")
        elif kind == GOT:
            at = at[0]
        require(destination(code, start, off) == at, "wrong destination")
    result = compare(body, code, rows)
    require(result["relocation_qualified"], "instruction mismatch")
    return result


def rejected(*args):
    try:
        validate(*args)
    except ValueError:
        return
    raise AssertionError("corruption accepted")


def audit(raw, built):
    objects, constants = built
    bounds = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}
    secs, data = sections(raw), tables(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]]
        return raw[sec["offset"] + va - sec["address"]:][:size]

    (name, (body, relocations)), = objects.items()
    code = read(STEP, bounds[STEP] - STEP)
    require(len(relocations) == len(FIELDS), "field count")
    rows, places = [], {}
    for (off, kind, addend, sym), (_, at, role) in zip(relocations, FIELDS):
        require(role in sym, "unexpected source symbol")
        require(places.setdefault(sym, at) == at, "one symbol for two addresses")
        rows.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym,
                         observed_destination=destination(code, STEP, off)))
    require(len(set(places.values())) == len(places), "two symbols for one address")
    for address, text in TEXTS.items():
        source, = [s for s, at in places.items() if at == address]
        require(constants[source] == text == read(address, len(text)), "constant")
    relative = {va: add for name in (".rela.dyn",) for va, info, add in struct.iter_unpack("<QQq", data[name])
                if info & 0xFFFFFFFF == 8}
    for slot, target in (HEX_NEXT, FORMAT):
        require(relative[slot] == target, "GOT slot")
    result = validate(code, STEP, body, rows)
    for i, row in enumerate(rows):
        rejected(code, STEP, body, rows[:i] + rows[i+1:])
        shifted = bytearray(code)
        struct.pack_into("<i", shifted, row["offset"], struct.unpack_from("<i", code, row["offset"])[0] + 8)
        rejected(shifted, STEP, body, rows)
    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        rejected(code, STEP, bad, rows)
    rejected(code, STEP, body[:-1], rows)
    record = dict(start=STEP, end=bounds[STEP], symbol=name, source_offset=0,
                  source_body_sha256=digest(body), target_sha256=digest(code),
                  relocations=rows, comparison=result)
    return body, dict(sha256=SHA, flags=FLAGS, records=[record])


def registry_check(report, before):
    windows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    for start in CALLEES:
        require(len([w for w in windows if w["start"] == start]) == 1, "callee without a window")
    rec, = report["records"]
    hits = [w for w in windows if w["start"] < rec["end"] and rec["start"] < w["end"]]
    if before:
        require(not hits, "already covered")
    else:
        w, = hits
        require((w["start"], w["end"], w["component"]) == (rec["start"], rec["end"], "foundation"), "overlap")
        require(w["source"]["body_sha256"] == rec["source_body_sha256"]
                and w["target_body_sha256"] == rec["target_sha256"], "registration drift")
    print("Registry check passed", "before" if before else "after", "registration")


def stable(text):
    """Drop symbol and constant hashes, which depend on the checkout path."""
    text = re.sub(r"anon\.[0-9a-f]{32}\.(\d+)\.llvm\.\d+", r"anon.<path-hash>.\1", text)
    text = re.sub(r"\.llvm\.\d+", ".llvm.<path-hash>", text)
    return re.sub(r"17h[0-9a-f]{16}E", "17h<path-hash>E", text).encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--before", action="store_true")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "artifact digest")
    print(HERE.name, "node115", SHA, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as a, tempfile.TemporaryDirectory(dir=ROOT / "work") as b:
        with ThreadPoolExecutor(2) as pool:
            first, second = pool.map(build, (Path(a), Path(b)))
    require(first == second, "two clean builds disagree")
    bodies, report = audit(raw, first)
    report["compiler"] = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    registry_check(report, args.before)
    for path, content in [(HERE / "bodies.bin", bodies),
                          (HERE / "records.json", stable(json.dumps(report, indent=2) + "\n"))]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    print(report["compiler"], "two clean offline locked builds agree")
    for r in report["records"]:
        c, n = r["comparison"], len(r["relocations"])
        print(hex(r["start"]), f"{c['raw_equal_bytes']}/{c['bytes']} raw",
              f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA,",
              f"rejected {c['bytes']} flips, {n} omissions, {n} redirects, 1 truncation")


if __name__ == "__main__":
    main()
