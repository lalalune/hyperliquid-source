"""Rebuild the node 115 output file setter and compare it with every field checked."""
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
from packet_files import packet_row

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
STEP = 0x51CF360
ROLE = "4open17h"
PC32, PLT, GOT = 2, 4, 9
STREAMING = 0x4415A7
BY_BLOCK = 0x44AEC9
STATES = 0x91C33C
TRADES = 0x91FCC0
FILLS = 0x91FCCB
TWAPS = 0x91FCD5
DIFFS = 0x91FCE7
ORDERS = 0x91FCFA
MISC = 0x91FD0D
HIP3 = 0x91FD18
ACTIONS = 0x91FD2B
BLOCKS = 0x91FD49
BOTH_SET = 0x91FD5F
STR_FMT = 0x5616320
UNWIND = 0x63F0A50
PANIC_PLACE = 0x64A3660
MALLOC = 0x64DF480
ALLOC_ERROR = 0x64DF498
SDALLOCX = 0x64DF4A0
CLEANUP = 0x64DF4C0
MEMCPY = 0x64DF508
PANIC_FMT = 0x64DF6B8
FORMAT = 0x64DF6E8
FLUSH = 0x64E0F88
OPEN_DAILY = 0x64E0F98
TO_HOURLY = 0x64E0FA0
BUCKET = 0x64E1058
HUB_DROP = 0x64EBC10
# Ordered fields: type, addend, address of the named object or slot.
# Reviewed in the target disassembly.
FIELDS = [
    (GOT, -4, FLUSH), (PC32, -4, TRADES), (PC32, -4, STR_FMT), (PC32, -4, BY_BLOCK), (GOT, -4, FORMAT),
    (PC32, -4, FILLS), (PC32, -4, STR_FMT), (PC32, -4, BY_BLOCK), (GOT, -4, FORMAT), (GOT, -4, MALLOC),
    (PC32, -4, STR_FMT), (PC32, -4, STREAMING), (GOT, -4, FORMAT), (GOT, -4, OPEN_DAILY), (GOT, -4, TO_HOURLY),
    (GOT, -4, MEMCPY), (GOT, -4, SDALLOCX), (GOT, -4, MEMCPY), (PC32, -4, DIFFS), (PC32, -4, STR_FMT),
    (PC32, -4, BY_BLOCK), (GOT, -4, FORMAT), (PC32, -4, STR_FMT), (PC32, -4, STREAMING), (GOT, -4, FORMAT),
    (GOT, -4, MALLOC), (GOT, -4, OPEN_DAILY), (GOT, -4, TO_HOURLY), (GOT, -4, MEMCPY), (GOT, -4, SDALLOCX),
    (GOT, -4, MEMCPY), (PC32, -4, TWAPS), (PC32, -4, STR_FMT), (PC32, -4, BY_BLOCK), (GOT, -4, FORMAT),
    (PC32, -4, STR_FMT), (PC32, -4, STREAMING), (GOT, -4, FORMAT), (GOT, -4, MALLOC), (PC32, -4, TWAPS),
    (GOT, -4, MALLOC), (PC32, -4, DIFFS), (GOT, -4, OPEN_DAILY), (GOT, -4, TO_HOURLY), (GOT, -4, MEMCPY),
    (GOT, -4, SDALLOCX), (GOT, -4, MEMCPY), (PC32, -4, MISC), (PC32, -4, STR_FMT), (PC32, -4, BY_BLOCK),
    (GOT, -4, FORMAT), (PC32, -4, STR_FMT), (PC32, -4, STREAMING), (GOT, -4, FORMAT), (GOT, -4, OPEN_DAILY),
    (GOT, -4, TO_HOURLY), (GOT, -4, MEMCPY), (GOT, -4, SDALLOCX), (GOT, -4, MEMCPY), (PC32, -4, ORDERS),
    (PC32, -4, STR_FMT), (PC32, -4, BY_BLOCK), (GOT, -4, FORMAT), (PC32, -4, STR_FMT), (PC32, -4, STREAMING),
    (GOT, -4, FORMAT), (GOT, -4, MALLOC), (PC32, -4, ORDERS), (GOT, -4, OPEN_DAILY), (GOT, -4, TO_HOURLY),
    (GOT, -4, MEMCPY), (GOT, -4, SDALLOCX), (GOT, -4, MEMCPY), (PC32, -4, HIP3), (PC32, -4, STR_FMT),
    (PC32, -4, BY_BLOCK), (GOT, -4, FORMAT), (PC32, -4, STR_FMT), (PC32, -4, STREAMING), (GOT, -4, FORMAT),
    (GOT, -4, MALLOC), (GOT, -4, OPEN_DAILY), (GOT, -4, TO_HOURLY), (GOT, -4, MEMCPY), (GOT, -4, SDALLOCX),
    (GOT, -4, MEMCPY), (PC32, -4, ACTIONS), (PC32, -4, STR_FMT), (PC32, -4, BY_BLOCK), (GOT, -4, FORMAT),
    (PC32, -4, STR_FMT), (PC32, -4, STREAMING), (GOT, -4, FORMAT), (GOT, -4, MALLOC), (PC32, -4, HIP3),
    (GOT, -4, OPEN_DAILY), (GOT, -4, TO_HOURLY), (GOT, -4, MEMCPY), (GOT, -4, SDALLOCX), (GOT, -4, MEMCPY),
    (PLT, -4, 0x57C4420), (PLT, -4, 0x4E33EF0), (PLT, -4, 0x57C5CF0), (PLT, -4, 0x5B57A00), (GOT, -4, MEMCPY),
    (GOT, -4, HUB_DROP), (PC32, -4, STR_FMT), (PC32, -4, STREAMING), (GOT, -4, FORMAT), (GOT, -4, MALLOC),
    (PC32, 10, ACTIONS), (PC32, -4, ACTIONS), (GOT, -4, OPEN_DAILY), (GOT, -4, TO_HOURLY), (GOT, -4, MEMCPY),
    (GOT, -4, SDALLOCX), (GOT, -4, MEMCPY), (PC32, -4, BLOCKS), (GOT, -4, OPEN_DAILY), (GOT, -4, TO_HOURLY),
    (GOT, -4, MEMCPY), (GOT, -4, MEMCPY), (PC32, -4, STATES), (GOT, -4, OPEN_DAILY), (GOT, -4, TO_HOURLY),
    (GOT, -4, MEMCPY), (GOT, -4, BUCKET), (GOT, -4, SDALLOCX), (PC32, -4, BOTH_SET), (PC32, -4, PANIC_PLACE),
    (GOT, -4, PANIC_FMT), (GOT, -4, ALLOC_ERROR), (GOT, -4, ALLOC_ERROR), (GOT, -4, ALLOC_ERROR),
    (GOT, -4, ALLOC_ERROR), (GOT, -4, ALLOC_ERROR), (GOT, -4, ALLOC_ERROR), (GOT, -4, ALLOC_ERROR),
    (GOT, -4, ALLOC_ERROR), (PLT, -4, 0x51C8100), (PLT, -4, 0x51C8100), (PLT, -4, 0x51C8100),
    (PLT, -4, 0x51C7590), (PLT, -4, 0x51C7590), (PLT, -4, 0x51C7590), (PLT, -4, 0x51C6040),
    (PLT, -4, 0x51C6040), (PLT, -4, 0x51C6040), (PLT, -4, 0x51C7660), (PLT, -4, 0x51C7660),
    (PLT, -4, 0x51C7660), (PLT, -4, 0x51B2C50), (PLT, -4, 0x50F2030), (GOT, -4, SDALLOCX), (PLT, -4, 0x51B5FD0),
    (PLT, -4, 0x51B5450), (PLT, -4, 0x51C61E0), (PLT, -4, 0x51C7130), (PLT, -4, 0x51C16D0), (GOT, -4, CLEANUP),
    (GOT, -4, HUB_DROP), (GOT, -4, SDALLOCX), (PLT, -4, 0x51C8100), (GOT, -4, CLEANUP), (GOT, -4, SDALLOCX),
    (PLT, -4, 0x51C7590), (GOT, -4, CLEANUP), (GOT, -4, SDALLOCX), (PLT, -4, 0x51C6040), (GOT, -4, CLEANUP),
    (GOT, -4, SDALLOCX), (PLT, -4, 0x51C7660), (GOT, -4, CLEANUP), (GOT, -4, SDALLOCX), (PLT, -4, 0x51C73C0),
    (GOT, -4, SDALLOCX), (PLT, -4, 0x51C7760), (GOT, -4, SDALLOCX), (PLT, -4, 0x51AFC90), (GOT, -4, SDALLOCX),
    (PLT, -4, 0x51C6850), (PLT, -4, 0x51B1AB0), (PLT, -4, 0x51AF230), (PLT, -4, 0x51C8400),
    (PLT, -4, 0x51AF330), (PLT, -4, 0x51AF470), (PLT, -4, 0x51AF0F0), (PLT, -4, 0x51B5DA0),
    (PLT, -4, 0x51C8640), (GOT, -4, CLEANUP), (PLT, -4, UNWIND), (GOT, -4, SDALLOCX), (PLT, -4, UNWIND),
]
# Read-only bytes: format templates and strings, equal as wholes.
TEXTS = [BY_BLOCK, STREAMING, TRADES, FILLS, TWAPS, DIFFS, ORDERS, MISC, HIP3,
         ACTIONS, BLOCKS, STATES, BOTH_SET]
# The compiled symbol at each address. The type arguments are those of the stand-in rows.
ROLES = {
    FLUSH: "10base_files5FLUSH",
    STR_FMT: "$RF$T$u20$as$u20$core..fmt..Display",
    FORMAT: "6format12format_inner",
    MALLOC: "_rjem_malloc",
    OPEN_DAILY: "liner_new",
    TO_HOURLY: "liner_hourly",
    MEMCPY: "memcpy",
    SDALLOCX: "_rjem_sdallocx",
    0x57C4420: "7hub_dir",
    0x4E33EF0: "8open_hub",
    0x57C5CF0: "5table",
    0x5B57A00: "6tables",
    HUB_DROP: "9drop_slow",
    BUCKET: "replica_bucket",
    PANIC_FMT: "9panic_fmt",
    ALLOC_ERROR: "12handle_error",
    0x51C8100: "drop_in_place$LT$output_files..Mode$LT$output_files..Loud$LT$3_usize$C$10_usize$GT$$GT$$GT",
    0x51C7590: "drop_in_place$LT$output_files..Mode$LT$output_files..Loud$LT$2_usize$C$22_usize$GT$$GT$$GT",
    0x51C6040: "drop_in_place$LT$output_files..Mode$LT$output_files..Loud$LT$1_usize$C$28_usize$GT$$GT$$GT",
    0x51C7660: "drop_in_place$LT$output_files..Mode$LT$output_files..Loud$LT$2_usize$C$5_usize$GT$$GT$$GT$",
    0x51B2C50: "drop_in_place$LT$core..option..Option$LT$output_files..States$GT$$GT$",
    0x50F2030: "drop_in_place$LT$output_files..L1Map$LT$u64$C$$u5b$alloc..string..String$u3b$$u20$5$u5d$$G",
    0x51B5FD0: "drop_in_place$LT$core..option..Option$LT$output_files..Sampler$LT$$u5b$alloc..string..Str",
    0x51B5450: "drop_in_place$LT$core..option..Option$LT$output_files..Sampler$LT$$u5b$alloc..string..Str",
    0x51C61E0: "drop_in_place$LT$alloc..vec..Vec$LT$$u5b$alloc..string..String$u3b$$u20$2$u5d$$GT$$GT$",
    0x51C7130: "drop_in_place$LT$output_files..Evm$GT$",
    0x51C16D0: "drop_in_place$LT$output_files..Writers$GT$",
    CLEANUP: "16panic_in_cleanup",
    0x51C73C0: "drop_in_place$LT$output_files..Mode$LT$output_files..Rows$LT$1_usize$C$18_usize$GT$$GT$$GT",
    0x51C7760: "drop_in_place$LT$output_files..Mode$LT$output_files..Row$LT$2_usize$C$4_usize$GT$$GT$$GT$1",
    0x51AFC90: "drop_in_place$LT$output_files..Mode$LT$output_files..Row$LT$3_usize$C$31_usize$GT$$GT$$GT$",
    0x51C6850: "drop_in_place$LT$output_files..Mode$LT$output_files..Row$LT$1_usize$C$2_usize$GT$$GT$$GT$1",
    0x51B1AB0: "drop_in_place$LT$core..option..Option$LT$output_files..Writer$LT$output_files..Loud$LT$3_",
    0x51AF230: "drop_in_place$LT$core..option..Option$LT$output_files..Writer$LT$output_files..Loud$LT$2_",
    0x51C8400: "drop_in_place$LT$core..option..Option$LT$output_files..Writer$LT$output_files..Loud$LT$1_",
    0x51AF330: "drop_in_place$LT$core..option..Option$LT$output_files..Writer$LT$output_files..Loud$LT$2_",
    0x51AF470: "drop_in_place$LT$core..option..Option$LT$output_files..Writer$LT$output_files..Row$LT$2_u",
    0x51AF0F0: "drop_in_place$LT$core..option..Option$LT$output_files..Writer$LT$output_files..Rows$LT$1_",
    0x51B5DA0: "drop_in_place$LT$core..option..Option$LT$output_files..Writer$LT$output_files..Row$LT$3_u",
    0x51C8640: "drop_in_place$LT$core..option..Option$LT$output_files..Writer$LT$output_files..Row$LT$1_u",
    UNWIND: "_Unwind_Resume",
    **dict.fromkeys([*TEXTS, PANIC_PLACE], "anon."),
}
SLOTS = {FLUSH: 0x64FFE50,
         FORMAT: 0x141E3A0,
         MALLOC: 0x6355830,
         OPEN_DAILY: 0x1546700,
         TO_HOURLY: 0x1546000,
         SDALLOCX: 0x635DE30,
         HUB_DROP: 0x5A8E530,
         BUCKET: 0x154AA00,
         PANIC_FMT: 0x1680E80,
         ALLOC_ERROR: 0x141E264,
         CLEANUP: 0x1680CAB}
IMPORTS = {MEMCPY: b"memcpy\0"}
# Direct callees and slot functions registered by earlier packets.
CALLEES = sorted({at for kind, _, at in FIELDS if kind == PLT and at != UNWIND}
                 | {STR_FMT} | (set(SLOTS.values()) - {SLOTS[FLUSH]}))


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


def build(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release",
                    "--bin", "output-files", "--target-dir", str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    objects, blobs = {}, {}
    for path in (tmp / "release/deps").glob("output_files-*.output_files.*.rcgu.o"):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        secs, data = sections(raw), tables(raw)
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
        strings = data[".strtab"]

        def symbol(index):
            at, _, _, sec, value, size = syms[index]
            name = strings[at:strings.index(b"\0", at)].decode() or secs[sec]["name"]
            if "anon." in name:
                # A section symbol stands for a section that holds one constant.
                section = secs[sec]["name"]
                size = size or len(data[section])
                name = name[name.index("anon."):]
                found = {}
                for f, info, add in struct.iter_unpack("<QQq", data.get(".rela" + section, b"")):
                    if value <= f < value + size:
                        _, _, _, to, start, _ = syms[info >> 32]
                        found[f - value] = data.get(secs[to]["name"], b"")[start + add:] if to else b""
                blobs[name] = (data[section][value:value + size], found)
                return name
            require(value == 0, "nonzero symbol offset")
            return re.sub(r"^\.(text|bss|data\.rel\.ro|data)\.", "", name)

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
    return objects, blobs


def destination(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def validate(code, start, body, rows):
    require(len(code) == len(body), "extent")
    require(len(rows) == len(FIELDS), "missing or extra field")
    for row, (kind, addend, at) in zip(rows, FIELDS):
        off = row["offset"]
        require((row["kind"], row["addend"]) == (kind, addend), "RELA type")
        require(body[off:off+4] == bytes(4), "placed operand")
        if kind == PLT:
            require(body[off-1] == code[off-1] == 0xE8, "expected direct call")
        require(destination(code, start, off) - 4 - addend == at, "wrong destination")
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
    objects, blobs = built
    frames = {f["start"]: f for f in eh_frame_records(raw)[1]}
    bounds = {start: f["end"] for start, f in frames.items()}
    secs, data = sections(raw), tables(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]]
        return raw[sec["offset"] + va - sec["address"]:][:size]

    relative = {va: a for va, i, a in struct.iter_unpack("<QQq", data[".rela.dyn"]) if i == 8}
    for slot, function in SLOTS.items():
        require(relative[slot] == function and (slot == FLUSH or function in bounds), "GOT slot")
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
    for (off, kind, addend, sym), (_, _, at) in zip(relocations, FIELDS):
        require(ROLES[at] in sym, "unexpected source symbol")
        require(places.setdefault(sym, at) == at, "one symbol for two addresses")
        rows.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym,
                         observed_destination=destination(code, STEP, off)))
    require(len(set(places.values())) == len(places), "two symbols for one address")
    source = {at: sym for sym, at in places.items()}
    for address in TEXTS:
        blob, fields = blobs[source[address]]
        require(blob and not fields and read(address, len(blob)) == blob, "string or template")
    # The panic location is the node's own file, so only its content is pinned here.
    _, length, line, column = struct.unpack("<QQII", read(PANIC_PLACE, 24))
    require((read(relative[PANIC_PLACE], length), line, column) == (b"node/src/aux.rs", 262, 13), "panic location")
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
    windows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    for start in CALLEES:
        require(len([w for w in windows if w["start"] == start]) == 1, "callee without a window")
    rec, = report["records"]
    hits = [w for w in windows if w["start"] < rec["end"] and rec["start"] < w["end"]]
    if before:
        require(not hits, "already covered")
    else:
        w = packet_row(hits[0], HERE.name)  # before later relocation packets
        require(len(hits) == 1, "overlap")
        require((w["start"], w["end"], w["component"]) == (rec["start"], rec["end"], "node-runtime"), "overlap")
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
