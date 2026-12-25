"""Rebuild the node 115 file name fold and compare it with every field checked."""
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
FLAGS = ["-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
PLT, GOT = 4, 9
START, CALLER, SITE = 0x155CA60, 0x153F7B0, 0x153F873
DYING_NEXT, DROP_ITER, RESUME = 0x153C970, 0x1542D60, 0x63F0A50
MEMCPY = 0x64DF508
# GOT slot and the function it holds.
SLOTS = {
    0x64E0938: 0x5CAB560,  # Components::next_back
    0x64DFCA8: 0x16815E0,  # from_utf8, one body with from_utf8_mut
    0x64DF480: 0x6355830,  # malloc
    0x64DF4A0: 0x635DE30,  # sdallocx
    0x64DF498: 0x141E264,  # raw_vec::handle_error
    0x64DF4C0: 0x1680CAB,  # panic_in_cleanup
}
CALLEES = [DYING_NEXT, DROP_ITER, *SLOTS.values()]
# Ordered fields: type, address of the function or slot, symbol fragment.
# Reviewed in the target disassembly. Every addend is -4.
FIELDS = [
    (PLT, DYING_NEXT, "10dying_next"),
    (GOT, 0x64E0938, "10Components"),
    (GOT, 0x64DFCA8, "9from_utf8"),
    (GOT, 0x64DF480, "_rjem_malloc"),
    (GOT, MEMCPY, "memcpy"),
    (GOT, 0x64DF4A0, "_rjem_sdallocx"),
    (PLT, DYING_NEXT, "10dying_next"),
    (GOT, 0x64DF4A0, "_rjem_sdallocx"),
    (PLT, DYING_NEXT, "10dying_next"),
    (GOT, 0x64DF498, "12handle_error"),
    (GOT, 0x64DF4A0, "_rjem_sdallocx"),
    (PLT, DROP_ITER, "map..IntoIter"),
    (PLT, RESUME, "_Unwind_Resume"),
    (GOT, 0x64DF4C0, "16panic_in_cleanup"),
]


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


def build(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release",
                    "--lib", "--target-dir", str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    objects = {}
    for path in (tmp / "release/deps").glob("bridge_file_name_set.bridge_file_name_set.*.rcgu.o"):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        secs, data = sections(raw), tables(raw)
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
        strings = data[".strtab"]

        def symbol(index):
            at, _, _, sec, value, _ = syms[index]
            require(value == 0, "nonzero symbol offset")
            return strings[at:strings.index(b"\0", at)].decode() or secs[sec]["name"].removeprefix(".text.")

        for at, info, _, sec, value, _ in syms:
            name = strings[at:strings.index(b"\0", at)].decode()
            if info & 15 != 2 or not sec or "Iterator$GT$4fold17h" not in name and "from_iter17h" not in name:
                continue
            section = secs[sec]["name"]
            require(value == 0 and section == ".text." + name, "function symbol inside a section")
            require(name not in objects, "duplicate definition")
            objects[name] = (data[section], sorted(
                (off, info & 0xFFFFFFFF, add, symbol(info >> 32))
                for off, info, add in struct.iter_unpack("<QQq", data.get(".rela" + section, b""))))
    return objects


def destination(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def validate(code, start, body, rows, expected):
    require(len(code) == len(body), "extent")
    require(len(rows) == len(expected), "missing or extra field")
    for row, (kind, at, _) in zip(rows, expected):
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


def imports(raw, data):
    """GOT slot to imported symbol name."""
    names = {}
    for table in (".rela.dyn", ".rela.plt"):
        for slot, info, _ in struct.iter_unpack("<QQq", data[table]):
            if info & 0xFFFFFFFF in (6, 7):
                at, = struct.unpack_from("<I", data[".dynsym"], 24 * (info >> 32))
                names[slot] = data[".dynstr"][at:data[".dynstr"].index(b"\0", at)].decode()
    return names


def audit(raw, objects):
    bounds = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}
    secs, data = sections(raw), tables(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]]
        return raw[sec["offset"] + va - sec["address"]:][:size]

    relative = {va: a for va, i, a in struct.iter_unpack("<QQq", data[".rela.dyn"]) if i == 8}
    names = imports(raw, data)
    require(all(relative[slot] == function for slot, function in SLOTS.items()), "GOT slot")
    require(names[MEMCPY] == "memcpy", "memcpy slot")
    stub = read(RESUME, 6)
    require(stub[:2] == b"\xff\x25", "import stub")
    require(names[RESUME + 6 + struct.unpack_from("<i", stub, 2)[0]] == "_Unwind_Resume", "unwinder stub")
    # The fold that a vector collector calls, as in the target.
    name, = {sym for fn, (_, rows) in objects.items() if "from_iter17h" in fn
             for _, _, _, sym in rows if "4fold17h" in sym}
    require(CALLER <= SITE < bounds[CALLER], "call site outside the caller")
    require(read(SITE, 1) == b"\xe8" and destination(read(SITE, 5), SITE, 1) == START, "target caller")
    body, relocations = objects[name]
    code = read(START, bounds[START] - START)
    require(len(relocations) == len(FIELDS), "field count")
    rows, places = [], {}
    for (off, kind, addend, sym), (_, at, role) in zip(relocations, FIELDS):
        require(role in sym, "unexpected source symbol")
        require(places.setdefault(sym, at) == at, "one symbol for two addresses")
        rows.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym,
                         observed_destination=destination(code, START, off)))
    require(len(places) == len({r["observed_destination"] for r in rows}), "one address for two symbols")
    result = validate(code, START, body, rows, FIELDS)
    for i, row in enumerate(rows):
        rejected(code, START, body, rows[:i] + rows[i+1:], FIELDS)
        shifted = bytearray(code)
        struct.pack_into("<i", shifted, row["offset"], struct.unpack_from("<i", code, row["offset"])[0] + 8)
        rejected(shifted, START, body, rows, FIELDS)
    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        rejected(code, START, bad, rows, FIELDS)
    rejected(code, START, body[:-1], rows, FIELDS)
    record = dict(start=START, end=bounds[START], component="bridge", symbol=name, source_offset=0,
                  source_body_sha256=digest(body), target_sha256=digest(code), relocations=rows, comparison=result)
    return body, dict(sha256=SHA, flags=FLAGS, records=[record])


def registry_check(report, before):
    registry = load_registry(ROOT)
    windows = [w for w in registry["windows"] if w["target"] == "node115"]
    for start in CALLEES:
        require(len([w for w in windows if w["start"] == start]) == 1, "callee without a window")
    for rec in report["records"]:
        hits = [w for w in windows if w["start"] < rec["end"] and rec["start"] < w["end"]]
        if before:
            require(not hits, "already covered")
            continue
        w, = hits
        require((w["start"], w["end"], w["component"]) == (rec["start"], rec["end"], rec["component"]), "overlap")
        # A later packet may replace the row with a better body, checked here against node 115.
        w = ReplacedRows(ROOT, registry).pinned(w, lambda r: r["evidence"].startswith(f"research/work-items/{HERE.name}/"),
                                                same=("id", "target", "start", "end", "target_body_sha256"))
        require(w["source"]["body_sha256"] == rec["source_body_sha256"]
                and w["target_body_sha256"] == rec["target_sha256"], "registration drift")
    print("Registry check passed", "before" if before else "after", "registration")


def stable(text):
    """Drop symbol and constant hashes, which depend on the checkout path."""
    text = re.sub(r"anon\.[0-9a-f]{32}\.(\d+)", r"anon.<path-hash>.\1", text)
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
