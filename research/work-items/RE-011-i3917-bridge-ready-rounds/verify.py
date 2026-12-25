"""Rebuild the node 115 search for ready vote rounds and compare it with every field checked."""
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
FLAGS = ["-Csave-temps", "-Cllvm-args=-import-instr-limit=60",
         "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
STEP = 0x36879A0
ROLE = "5ready17h"
PC32, PLT, GOT = 2, 4, 9
UNWIND = 0x63F0A50
ADD_LOCATION, MAP_LOCATION = 0x64841F0, 0x646F278
HIGH_WORDS, HIGH_VALUES = 0x451210, 0x450170
MEMCMP, UNWRAP, CLEANUP = 0x64DFB50, 0x64DF830, 0x64DF4C0
MEMCPY = 0x64DF508
# Ordered fields: type, address of the named object or slot, symbol fragment.
# Reviewed in the target disassembly. Every addend is -4.
FIELDS = [
    (GOT, MEMCPY, "memcpy"),
    (PLT, 0x4506100, "vote_map..IterMut"),
    (PLT, 0x37CCF90, "btree..map..Iter"),
    (PLT, 0x451D640, "9from_iter"),
    (PLT, 0x36C7F70, "12stake_quorum"),
    (PLT, 0x392FFE0, "BTreeMap"),
    (PLT, 0x451F3B0, "9from_iter"),
    (PLT, 0x37C5980, "btree..map..Iter"),
    (GOT, MEMCMP, "memcmp"),
    (PC32, HIGH_WORDS, ".LCPI"),
    (PC32, HIGH_VALUES, ".LCPI"),
    (PLT, 0x39094E0, "10dying_next"),
    (PLT, 0x391E790, "13clone_subtree"),
    (PLT, 0x4586260, "VecDeque"),
    (PLT, 0x391C6A0, "13clone_subtree"),
    (PLT, 0x4587AB0, "VecDeque"),
    (GOT, 0x64E8CF0, "8grow_one"),
    (PC32, ADD_LOCATION, "anon."),
    (GOT, 0x64DF520, "24panic_const_add_overflow"),
    (PC32, MAP_LOCATION, "anon."),
    (GOT, UNWRAP, "13unwrap_failed"),
    (PC32, MAP_LOCATION, "anon."),
    (GOT, UNWRAP, "13unwrap_failed"),
    (PLT, 0x36D69C0, "drop_in_place$LT$$LP$vote_map..Map"),
    (GOT, CLEANUP, "16panic_in_cleanup"),
    (PLT, 0x392FFE0, "BTreeMap"),
    (PLT, 0x36CD770, "drop_in_place$LT$vote_map..Map"),
    (PLT, 0x3935F50, "BTreeMap"),
    (GOT, CLEANUP, "16panic_in_cleanup"),
    (PLT, 0x36D9B60, "drop_in_place$LT$alloc..vec..Vec"),
    (PLT, UNWIND, "_Unwind_Resume"),
    (GOT, CLEANUP, "16panic_in_cleanup"),
]
SLOTS = {0x64E8CF0: 0x43BC8A0, 0x64DF520: 0x1681DA0, UNWRAP: 0x1680C10, CLEANUP: 0x1680CAB}
IMPORTS = {MEMCPY: b"memcpy\0", MEMCMP: b"memcmp\0"}
# Direct callees and slot functions registered by earlier packets.
CALLEES = sorted({at for kind, at, _ in FIELDS if kind == PLT and at != UNWIND} | set(SLOTS.values()))


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


def locations(secs, data, syms, strings):
    """Panic locations of one object: symbol to (file, line, column)."""
    found = {}
    for at, _, _, sec, value, size in syms:
        if not 0 < sec < len(secs) or size != 24:
            continue
        section = secs[sec]["name"]
        fields = [f for f in struct.iter_unpack("<QQq", data.get(".rela" + section, b"")) if f[0] == value]
        if len(fields) != 1:
            continue
        _, info, add = fields[0]
        _, _, _, text, start, _ = syms[info >> 32]
        word, length, line, column = struct.unpack_from("<QQII", data[section], value)
        if info & 0xFFFFFFFF != 1 or word or not 0 < text < len(secs):
            continue
        file = data[secs[text]["name"]][start + add:][:length]
        found[strings[at:strings.index(b"\0", at)].decode()] = (file, line, column)
    return found


def build(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release",
                    "--lib", "--target-dir", str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    objects, places, constants = {}, {}, {}
    for path in (tmp / "release/deps").glob("bridge_ready_rounds.bridge_ready_rounds.*.rcgu.o"):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        secs, data = sections(raw), tables(raw)
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
        strings = data[".strtab"]
        places.update(locations(secs, data, syms, strings))

        def symbol(index):
            at, _, _, sec, value, _ = syms[index]
            name = strings[at:strings.index(b"\0", at)].decode()
            if name.startswith(".LCPI"):
                size = {".rodata.cst8": 8, ".rodata.cst16": 16}[secs[sec]["name"]]
                constants[name] = data[secs[sec]["name"]][value:value + size]
                return name
            require(value == 0, "nonzero symbol offset")
            return name or secs[sec]["name"].removeprefix(".text.")

        for at, info, _, sec, value, _ in syms:
            name = strings[at:strings.index(b"\0", at)].decode()
            if info & 15 != 2 or not sec or ROLE not in name:
                continue
            section = secs[sec]["name"]
            require(value == 0 and section == ".text." + name, "function symbol inside a section")
            require(name not in objects, "duplicate definition")
            table = ".gcc_except_table." + name
            require(".rela" + table not in data, "exception table with relocations")
            objects[name] = (data[section], sorted(
                (off, info & 0xFFFFFFFF, add, symbol(info >> 32))
                for off, info, add in struct.iter_unpack("<QQq", data.get(".rela" + section, b""))), data.get(table, b""))
    return objects, places, constants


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
    objects, panics, constants = built
    frames = {f["start"]: f for f in eh_frame_records(raw)[1]}
    bounds = {start: f["end"] for start, f in frames.items()}
    secs, data = sections(raw), tables(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]]
        return raw[sec["offset"] + va - sec["address"]:][:size]

    relative = {va: a for va, i, a in struct.iter_unpack("<QQq", data[".rela.dyn"]) if i == 8}
    for slot, function in SLOTS.items():
        require(relative[slot] == function and function in bounds, "GOT slot")
    # The resume call goes through a PLT stub: jmp [rip+x] to a named slot.
    stub = read(UNWIND, 6)
    require(stub[:2] == b"\xff\x25", "PLT stub")
    slot = UNWIND + 6 + struct.unpack_from("<i", stub, 2)[0]
    index, = [i >> 32 for va, i, _ in struct.iter_unpack("<QQq", data[".rela.plt"]) if va == slot]
    at = struct.unpack_from("<I", data[".dynsym"], index * 24)[0]
    require(data[".dynstr"][at:].startswith(b"_Unwind_Resume\0"), "PLT symbol")
    imports = {va: i >> 32 for va, i, _ in struct.iter_unpack("<QQq", data[".rela.dyn"]) if i & 0xFFFFFFFF == 6}
    for slot, wanted in IMPORTS.items():
        at = struct.unpack_from("<I", data[".dynsym"], imports[slot] * 24)[0]
        require(data[".dynstr"][at:].startswith(wanted), "import slot")
    (name, (body, relocations, lsda)), = objects.items()
    code = read(STEP, bounds[STEP] - STEP)
    require(len(relocations) == len(FIELDS), "field count")
    rows, places = [], {}
    for (off, kind, addend, sym), (_, at, role) in zip(relocations, FIELDS):
        require(role in sym, "unexpected source symbol")
        require(places.setdefault(sym, at) == at, "one symbol for two addresses")
        rows.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym,
                         observed_destination=destination(code, STEP, off)))
    require(len(set(places.values())) == len(places), "two symbols for one address")
    # Panic locations: the same library file, line and column.
    for address in (ADD_LOCATION, MAP_LOCATION):
        source, = [s for s, at in places.items() if at == address]
        _, length, line, column = struct.unpack("<QQII", read(address, 24))
        require(panics[source] == (read(relative[address], length), line, column), "panic location")
    # The two constants that turn a count into a float.
    for address in (HIGH_WORDS, HIGH_VALUES):
        source, = [s for s, at in places.items() if at == address]
        require(constants[source] == read(address, len(constants[source])), "float constant")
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
    table = frames[STEP]["lsda"]
    require(lsda and read(table, len(lsda)) == lsda, "exception table")
    record = dict(start=STEP, end=bounds[STEP], symbol=name, source_offset=0,
                  source_body_sha256=digest(body), target_sha256=digest(code),
                  relocations=rows, comparison=result,
                  lsda=dict(address=table, bytes=len(lsda), sha256=digest(lsda)))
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
              f"rejected {c['bytes']} flips, {n} omissions, {n} redirects, 1 truncation,",
              f"exception table {r['lsda']['bytes']} bytes equal")


if __name__ == "__main__":
    main()
