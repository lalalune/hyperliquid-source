"""Rebuild the node 115 deposit finish step and compare it with every field checked."""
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
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from byte_progress import compare, digest, load_registry, require
from elf_index import sections
from fde_extents import eh_frame_records
from replaced_rows import ReplacedRows

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["-Csave-temps", "-Crelocation-model=pie", "-Cllvm-args=-import-instr-limit=40", "--emit=obj"]
STEP = 0x44D6680
PC32, PLT, GOT = 2, 4, 9
TEXT, FORCED = 0x7C624D, 0x64F01C0
# Ordered fields: type, addend, address of the named object or slot, symbol fragment.
# Reviewed in the target disassembly.
FIELDS = [
    (PLT, -4, 0x3CCBBB0, "small_map25SmallMap"),
    (PC32, -4, TEXT, ".rodata..Lanon"),
    (PC32, -4, 0x647DC70, ".data.rel.ro..Lanon"),
    (GOT, -4, 0x64DF770, "13expect_failed"),
    (PLT, -4, 0x454E400, "10insert_mut"),
    (PLT, -4, 0x3710370, "12insert_entry"),
    (GOT, -4, 0x64E2790, "4grow"),
    (PC32, 20, FORCED, "6FORCED"),
    (PC32, -4, TEXT, ".rodata..Lanon"),
    (PC32, -4, 0x647DC88, ".data.rel.ro..Lanon"),
    (GOT, -4, 0x64DF770, "13expect_failed"),
    (PC32, -4, FORCED, "6FORCED"),
    (PC32, 20, FORCED, "6FORCED"),
    (PC32, -4, 0x63FE250, ".data.rel.ro..Lanon"),
    (PC32, -4, 0x63FE278, ".data.rel.ro..Lanon"),
    (GOT, -4, 0x64DF9F0, "5futexNtB5_4Once4call"),
    (PC32, -4, 0x648BD40, ".data.rel.ro..Lanon"),
    (GOT, -4, 0x64E4EA8, "external_overflow"),
]
SLOTS = {0x64DF770: 0x1680BD0, 0x64E2790: 0x455EF60, 0x64DF9F0: 0x5C87D50, 0x64E4EA8: 0x4524E40}
LOCATIONS = {
    0x647DC70: (b"base/src/l1_map/entry.rs", 60, 13),
    0x647DC88: (b"base/src/l1_map/entry.rs", 64, 17),
    0x63FE278: (b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs", 219, 20),
    0x648BD40: (b"l1/src/qtys/mod.rs", 833, 1),
}
# Direct callees and the growth function, each registered by an earlier packet.
CALLEES = [0x3CCBBB0, 0x454E400, 0x3710370, 0x455EF60]


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


def build(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release",
                    "--lib", "--target-dir", str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    objects, texts = {}, {}
    for path in (tmp / "release/deps").glob("bridge_deposit_finish-*.rcgu.o"):
        raw = path.read_bytes()
        secs, data = sections(raw), tables(raw)
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
        strings = data[".strtab"]

        def symbol(index):
            at, _, _, sec, value, _ = syms[index]
            require(value == 0, "nonzero symbol offset")
            name = strings[at:strings.index(b"\0", at)].decode()
            return name or secs[sec]["name"].removeprefix(".text.")

        # Merged identical functions are aliases: several symbols name one section.
        # A symbol inside a section would be a partial body, so only offset zero counts.
        for at, info, _, sec, value, _ in syms:
            if info & 15 != 2 or not secs[sec]["name"].startswith(".text."):
                continue
            require(value == 0, "function symbol inside a section")
            name, section = strings[at:strings.index(b"\0", at)].decode(), secs[sec]["name"]
            require(name not in objects, "duplicate definition")
            objects[name] = (data[section], sorted(
                (off, info & 0xFFFFFFFF, add, symbol(info >> 32))
                for off, info, add in struct.iter_unpack("<QQq", data.get(".rela" + section, b""))))
        texts.update({n: d for n, d in data.items() if n.startswith(".rodata..Lanon")})
    return objects, texts


def destination(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def validate(code, start, body, rows):
    require(len(code) == len(body), "extent")
    require(len(rows) == len(FIELDS), "missing or extra field")
    for row, (kind, addend, at, _) in zip(rows, FIELDS):
        off = row["offset"]
        require((row["kind"], row["addend"]) == (kind, addend), "RELA type")
        require(body[off:off+4] == bytes(4), "placed operand")
        if kind == PLT:
            require(body[off-1] == code[off-1] == 0xE8, "expected direct call")
        require(destination(code, start, off) == at + addend + 4, "wrong destination")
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
    objects, texts = built
    bounds = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}
    secs, data = sections(raw), tables(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]]
        return raw[sec["offset"] + va - sec["address"]:][:size]

    relative = {va: a for va, i, a in struct.iter_unpack("<QQq", data[".rela.dyn"]) if i == 8}
    for slot, function in SLOTS.items():
        require(relative[slot] == function and function in bounds, "GOT slot")
    for at, (path, line, column) in LOCATIONS.items():
        size, *position = struct.unpack("<QII", read(at + 8, 16))
        require((read(relative[at], size), *position) == (path, line, column), "source location")
    name, = [n for n in objects if n == "finish_deposit"]
    body, relocations = objects[name]
    code = read(STEP, bounds[STEP] - STEP)
    require(len(relocations) == len(FIELDS), "field count")
    rows, places = [], {}
    for (off, kind, addend, sym), (_, _, at, role) in zip(relocations, FIELDS):
        require(role in sym, "unexpected source symbol")
        require(places.setdefault(sym, at) == at, "one symbol for two addresses")
        rows.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym,
                         observed_destination=destination(code, STEP, off)))
    require(len(set(places.values())) == len(places), "two symbols for one address")
    text, = [sym for sym, at in places.items() if at == TEXT]
    require(texts[text] == read(TEXT, 20) == b"Out of bounds access", "panic text")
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
    registry = load_registry(ROOT)
    windows = [w for w in registry["windows"] if w["target"] == "node115"]
    for start in CALLEES:
        require(len([w for w in windows if w["start"] == start]) == 1, "callee without a window")
    rec, = report["records"]
    hits = [w for w in windows if w["start"] < rec["end"] and rec["start"] < w["end"]]
    if before:
        require(not hits, "already covered")
    else:
        w, = hits
        require((w["start"], w["end"], w["component"]) == (rec["start"], rec["end"], "bridge"), "overlap")
        # A later packet may replace the row with a better body, checked here against node 115.
        w = ReplacedRows(ROOT, registry).pinned(w, lambda r: r["evidence"].startswith(f"research/work-items/{HERE.name}/"),
                                                same=("id", "target", "start", "end", "target_body_sha256"))
        require(w["source"]["body_sha256"] == rec["source_body_sha256"]
                and w["target_body_sha256"] == rec["target_sha256"], "registration drift")
    print("Registry check passed", "before" if before else "after", "registration")


def stable(text):
    """Drop symbol and constant hashes, which depend on the checkout path."""
    text = re.sub(r"Lanon\.[0-9a-f]{32}", "Lanon.<path-hash>", text)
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
