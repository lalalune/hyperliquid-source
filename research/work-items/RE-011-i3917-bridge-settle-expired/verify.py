"""Rebuild the node 115 settlement of expired bridge events and compare it with every field checked."""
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
import unwind_compare_115 as uc
from unwind_registry import frame_digest

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
PC32, PLT, GOT = 2, 4, 9
STEP, CALLER, SITE = 0x2922B10, 0x2BDF8F0, 0x2BEA045
RETAIN, POP, REMOVE, SEARCH_TREE = 0x2DCE370, 0x24C4190, 0x2DC9CA0, 0x1D661C0
BINARY_SEARCH, COLLECT_USERS, COLLECT_VEC = 0x24CB4B0, 0x22BDB00, 0x2383DB0
HASH, FIND, ENTRY, OR_DEFAULT = 0x2B6E540, 0x26FE6D0, 0x2DBC540, 0x2421AD0
DROP_QUEUE, DROP_CLAIMS, DROP_USERS, DROP_VOTES = 0x24F9FC0, 0x247CA00, 0x246E3A0, 0x292F990
DYING_NEXT, RESUME = 0x2447F90, 0x63F0A50
NEXT_LOCATION, FRONT_LOCATION, INDEX_LOCATION = 0x642FBC0, 0x642E318, 0x644AC20
WORDS, POWERS, ONE = 0x451210, 0x450170, 0x4592B0
SDALLOCX, MEMCMP, UNWRAP = 0x64DF4A0, 0x64DFB50, 0x64DF830
BOUNDS, IN_CLEANUP = 0x64DF620, 0x64DF4C0
CALLEES = [RETAIN, POP, REMOVE, SEARCH_TREE, BINARY_SEARCH, COLLECT_USERS, COLLECT_VEC, HASH, FIND, ENTRY,
           OR_DEFAULT, DROP_QUEUE, DROP_CLAIMS, DROP_USERS, DROP_VOTES, DYING_NEXT]
# File suffix, line and column, equal in the target and in our build.
PLACES = {
    NEXT_LOCATION: (b"btree/navigate.rs", 534, 47),
    FRONT_LOCATION: (b"btree/navigate.rs", 161, 36),
    INDEX_LOCATION: (b"src/map.rs", 820, 30),
}
# Floating-point constants of the threshold test, compared as bytes.
CONSTANTS = {WORDS: 16, POWERS: 16, ONE: 8}
# Ordered fields: type, address of the named object or slot, symbol fragment.
# Reviewed in the target disassembly. Every addend is -4.
FIELDS = [
    (PLT, RETAIN, "5steps6retain"),
    (PLT, POP, "11pop_expired"),
    (PLT, POP, "11pop_expired"),
    (PLT, REMOVE, "5steps6remove"),
    (PLT, SEARCH_TREE, "11search_tree"),
    (PLT, BINARY_SEARCH, "16binary_search_by"),
    (PLT, COLLECT_USERS, "9from_iter"),
    (PLT, DROP_QUEUE, "vec_deque..VecDeque"),
    (PLT, SEARCH_TREE, "11search_tree"),
    (PLT, BINARY_SEARCH, "16binary_search_by"),
    (PLT, COLLECT_USERS, "9from_iter"),
    (PLT, DYING_NEXT, "10dying_next"),
    (PLT, DROP_CLAIMS, "btree..map..BTreeMap"),
    (PLT, DROP_QUEUE, "vec_deque..VecDeque"),
    (GOT, SDALLOCX, "_rjem_sdallocx"),
    (PLT, HASH, "4hash"),
    (PLT, FIND, "4find"),
    (PLT, ENTRY, "5steps5entry"),
    (PLT, OR_DEFAULT, "10or_default"),
    (GOT, MEMCMP, "memcmp"),
    (PLT, DYING_NEXT, "10dying_next"),
    (PLT, COLLECT_VEC, "spec_from_iter_nested"),
    (PC32, WORDS, ".LCPI"),
    (PC32, POWERS, ".LCPI"),
    (PC32, ONE, ".LCPI"),
    (GOT, SDALLOCX, "_rjem_sdallocx"),
    (PC32, NEXT_LOCATION, "anon."),
    (GOT, UNWRAP, "13unwrap_failed"),
    (PC32, NEXT_LOCATION, "anon."),
    (GOT, UNWRAP, "13unwrap_failed"),
    (PC32, FRONT_LOCATION, "anon."),
    (GOT, UNWRAP, "13unwrap_failed"),
    (PC32, INDEX_LOCATION, "anon."),
    (GOT, BOUNDS, "18panic_bounds_check"),
    (PLT, DROP_USERS, "btree..map..BTreeMap"),
    (GOT, SDALLOCX, "_rjem_sdallocx"),
    (PLT, DROP_VOTES, "small_map..Votes"),
    (PLT, DROP_VOTES, "small_map..Votes"),
    (PLT, DROP_USERS, "btree..map..BTreeMap"),
    (GOT, IN_CLEANUP, "16panic_in_cleanup"),
    (GOT, IN_CLEANUP, "16panic_in_cleanup"),
    (PLT, DROP_USERS, "btree..map..BTreeMap"),
    (PLT, RESUME, "_Unwind_Resume"),
    (GOT, IN_CLEANUP, "16panic_in_cleanup"),
]


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


def locations(secs, data, syms):
    """Panic locations of one object: section or symbol to (file, line, column)."""
    found = {}
    for sec in secs:
        name = sec["name"]
        fields = list(struct.iter_unpack("<QQq", data.get(".rela" + name, b"")))
        if not re.match(r"\.data\.rel\.ro\.(\.L)?anon\.", name) or sec["size"] != 24 or len(fields) != 1:
            continue
        (at, info, add), = fields
        _, _, _, text, start, _ = syms[info >> 32]
        word, length, line, column = struct.unpack("<QQII", data[name])
        if at or info & 0xFFFFFFFF != 1 or word or not 0 < text < len(secs):
            continue
        found[name] = found[name.removeprefix(".data.rel.ro.")] = (data[secs[text]["name"]][start + add:][:length], line, column)
    return found


def build(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release",
                    "--lib", "--target-dir", str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    steps, places = [], {}
    for path in sorted((tmp / "release/deps").glob("bridge_settle_expired.bridge_settle_expired.*.rcgu.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        secs, data = sections(raw), tables(raw)
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
        strings = data[".strtab"]
        places.update(locations(secs, data, syms))
        for at, info, _, shndx, value, _ in syms:
            name = strings[at:strings.index(b"\0", at)].decode()
            if info & 15 != 2 or not shndx or "14settle_expired" not in name:
                continue
            section = secs[shndx]["name"]
            require(value == 0 and section == ".text." + name, "function symbol inside a section")
            rows, constants = [], {}
            for off, info, add in sorted(struct.iter_unpack("<QQq", data[".rela" + section])):
                at, _, _, sec, value, _ = syms[info >> 32]
                symbol = strings[at:strings.index(b"\0", at)].decode() or secs[sec]["name"].removeprefix(".text.")
                if symbol.startswith(".LCPI"):
                    constants[symbol] = data[secs[sec]["name"]][value:value + 16]
                else:
                    require(value == 0, "nonzero symbol offset")
                rows.append((off, info & 0xFFFFFFFF, add, symbol))
            steps.append((name, data[section], rows, constants, uc.Object(raw).frame(shndx, 0)))
    step, = steps
    return step, places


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


def audit(raw, built):
    (name, body, relocations, constants, unwind), panics = built
    frames = {f["start"]: f for f in eh_frame_records(raw)[1]}
    bounds = {start: f["end"] for start, f in frames.items()}
    secs, data = sections(raw), tables(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]]
        return raw[sec["offset"] + va - sec["address"]:][:size]

    relative = {va: a for va, i, a in struct.iter_unpack("<QQq", data[".rela.dyn"]) if i == 8}
    names = imports(raw, data)
    slots = (SDALLOCX, UNWRAP, BOUNDS, IN_CLEANUP)
    require(all(relative[slot] in bounds for slot in slots), "GOT slot")
    require(len({relative[slot] for slot in slots}) == len(slots), "distinct slots")
    require(names[MEMCMP] == "memcmp", "memcmp slot")
    stub = read(RESUME, 6)
    require(stub[:2] == b"\xff\x25", "import stub")
    require(names[RESUME + 6 + struct.unpack_from("<i", stub, 2)[0]] == "_Unwind_Resume", "unwinder stub")
    require(CALLER <= SITE < bounds[CALLER], "call site outside the caller")
    require(read(SITE, 1) == b"\xe8" and destination(read(SITE, 5), SITE, 1) == STEP, "target caller")

    code = read(STEP, bounds[STEP] - STEP)
    require(len(relocations) == len(FIELDS), "field count")
    rows, places = [], {}
    for (off, kind, addend, sym), (_, at, role) in zip(relocations, FIELDS):
        require(role in sym, "unexpected source symbol")
        require(places.setdefault(sym, at) == at, "one symbol for two addresses")
        rows.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym,
                         observed_destination=destination(code, STEP, off)))
    require(len(places) == len(set(places.values())), "one address for two symbols")
    source = {at: sym for sym, at in places.items()}
    for address, (file, line, column) in PLACES.items():
        word, length, *position = struct.unpack("<QQII", read(address, 24))
        require(read(relative[address], length).endswith(file) and position == [line, column], "target location")
        found = panics[source[address]]
        require(found[0].endswith(file) and found[1:] == (line, column), "panic location")
    for address, size in CONSTANTS.items():
        require(len(constants[source[address]][:size]) == size
                and constants[source[address]][:size] == read(address, size), "constant")

    result = validate(code, STEP, body, rows, FIELDS)
    for i, row in enumerate(rows):
        rejected(code, STEP, body, rows[:i] + rows[i+1:], FIELDS)
        shifted = bytearray(code)
        struct.pack_into("<i", shifted, row["offset"], struct.unpack_from("<i", code, row["offset"])[0] + 8)
        rejected(shifted, STEP, body, rows, FIELDS)
    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        rejected(code, STEP, bad, rows, FIELDS)
    rejected(code, STEP, body[:-1], rows, FIELDS)

    # Common record, personality, frame instructions, call sites, actions and types.
    frame = uc.Image(raw, uc.TARGET_NAMES).frame(STEP)
    require(not uc.differences(unwind, frame), "unwind record")
    for field in ("cfa", "lsda"):
        flipped = unwind[field][:-1] + bytes([unwind[field][-1] ^ 1])
        require(uc.differences(dict(unwind, **{field: flipped}), frame) == [field], "changed unwind record accepted")
    return body, dict(sha256=SHA, flags=FLAGS, records=[dict(
        start=STEP, end=bounds[STEP], component="bridge", symbol=name, source_offset=0,
        source_body_sha256=digest(body), target_sha256=digest(code), relocations=rows, comparison=result,
        unwind=dict(result="equal", record=frame_digest(frame), frame_bytes=len(frame["cfa"]),
                    table_bytes=len(frame["lsda"]), call_sites=len(frame["sites"])))])


def registry_check(report, before):
    windows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    for start in CALLEES:
        require(len([w for w in windows if w["start"] == start]) == 1, "callee without a window")
    for rec in report["records"]:
        hits = [w for w in windows if w["start"] < rec["end"] and rec["start"] < w["end"]]
        if before:
            require(not hits, "already covered")
            continue
        w, = hits
        require((w["start"], w["end"], w["component"]) == (rec["start"], rec["end"], rec["component"]), "overlap")
        # The relocation packet fills the fields of this body; its row keeps ours.
        compiled = w.get("prior_candidate", w)
        require(compiled["source"]["body_sha256"] == rec["source_body_sha256"]
                and w["target_body_sha256"] == rec["target_sha256"], "registration drift")
    print("Registry check passed", "before" if before else "after", "registration")


def stable(text):
    """Drop symbol and constant hashes, which depend on the checkout path."""
    text = re.sub(r"anon\.[0-9a-f]{32}\.(\d+)", r"anon.<path-hash>.\1", text)
    text = re.sub(r"\.llvm\.\d+", ".llvm.<path-hash>", text)
    return re.sub(r"17h[0-9a-f]{16}E", "17h<path-hash>E", text).encode()


def unwind_row(rec):
    """Ledger row for tools/unwind_registry.py."""
    return f"start\tresult\trecord\n{rec['start']:#x}\t{rec['unwind']['result']}\t{rec['unwind']['record']}\n".encode()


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
                          (HERE / "records.json", stable(json.dumps(report, indent=2) + "\n")),
                          (HERE / "unwind.tsv", unwind_row(report["records"][0]))]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    print(report["compiler"], "two clean offline locked builds agree")
    for r in report["records"]:
        c, n = r["comparison"], len(r["relocations"])
        print(hex(r["start"]), f"{c['raw_equal_bytes']}/{c['bytes']} raw",
              f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA,",
              f"rejected {c['bytes']} flips, {n} omissions, {n} redirects, 1 truncation;",
              f"unwind record {r['unwind']['record']} equal with {r['unwind']['call_sites']} call sites")


if __name__ == "__main__":
    main()
