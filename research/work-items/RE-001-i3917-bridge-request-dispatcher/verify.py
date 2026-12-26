"""Rebuild the BridgeRequest hash dispatcher 0x4526230 and its jump table, place, compare. Neither ELF is executed."""
import argparse
import json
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

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, NREL = 0x4526230, 0x4526e40, 59
TABLE, TABLE_END = 0x7d3708, 0x7d3728
CALLEES = {"enc0": 0x44e82d0, "enc1": 0x44e6980, "enc5": 0x44e96a0, "enc6": 0x44ea040,
           "enc7": 0x44e6c40, "update": 0x3676390, "_Unwind_Resume": 0x63f0a50}
GOT_HELPERS = {"convert": 0x3675e90, "absorb": 0x5cda910, "finalize": 0x5cdad40,
               "_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30, "handle_error": 0x141e264,
               "format_inner": 0x141e3a0, "role_fmt": 0x457cf20}


def chunk(data, sec):
    return data[sec["offset"]:sec["offset"] + sec["size"]]


def cstring(table, offset):
    return table[offset:table.index(0, offset)].decode()


def bindings(image):
    """Destinations from ELF metadata and bytes outside the blanked function and table."""
    secs = {s["name"]: s for s in sections(image)}
    fdes = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    require(fdes[START] == END, "dispatcher FDE extent")
    for key, va in CALLEES.items():
        require(key == "_Unwind_Resume" or va in fdes, "callee is not an FDE start: " + key)
    symbols = chunk(image, secs[".dynsym"])
    names = chunk(image, secs[".dynstr"])
    relative, imports = {}, {}
    for table in (".rela.dyn", ".rela.plt"):
        for va, info, add in struct.iter_unpack("<QQq", chunk(image, secs[table])):
            if info == 8:
                relative[va] = add
            elif info & 0xffffffff in (6, 7):
                name, = struct.unpack_from("<I", symbols, (info >> 32) * 24)
                imports[cstring(names, name), info & 0xffffffff] = va
    got = secs[".got"]
    out = {}
    for key, entry in GOT_HELPERS.items():
        slots = [va for va, dest in relative.items() if dest == entry
                 and got["address"] <= va < got["address"] + got["size"]]
        require(len(slots) == 1, "GOT slot not unique: " + key)
        out[key] = slots[0]
    out["memcpy"] = imports["memcpy", 6]
    plt = secs[".plt"]
    off = plt["offset"] + CALLEES["_Unwind_Resume"] - plt["address"]
    require(image[off:off + 2] == b"\xff\x25", "PLT stub")
    require(CALLEES["_Unwind_Resume"] + 6 + struct.unpack_from("<i", image, off + 2)[0]
            == imports["_Unwind_Resume", 7], "PLT binding")
    return out


def literal(image, data):
    ro, = [s for s in sections(image) if s["name"] == ".rodata"]
    pool = chunk(image, ro)
    require(pool.count(data) == 1, "literal not unique in .rodata: " + repr(data))
    return ro["address"] + pool.index(data)


def build(crate, directory):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--manifest-path", str(crate / "Cargo.toml"), "--target-dir", str(directory),
                    "--lib", "--", "-C", "save-temps"], check=True, cwd=ROOT,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    hits = []
    for obj in sorted((directory / "release/deps").glob("bridge_disp_probe.bridge_disp_probe.*.rcgu.o")):
        data = obj.read_bytes()
        secs = sections(data)
        names = [s["name"] for s in secs if s["name"].startswith(".text.") and "3Req4hash" in s["name"]]
        if names:
            hits.append((data, secs, names[0]))
    require(len(hits) == 1, "dispatcher symbol not unique")
    return hits[0]


def relocations(data, secs, name):
    tables = {s["name"]: chunk(data, s) for s in secs}
    syms = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
    rows = []
    for off, info, add in struct.iter_unpack("<QQq", tables[".rela" + name]):
        n, _, _, idx, value, _ = syms[info >> 32]
        sym = cstring(tables[".strtab"], n) if n else secs[idx]["name"]
        rows.append(dict(offset=off, type=info & 0xffffffff, addend=add, symbol=sym,
                         section=secs[idx]["name"] if idx else None, value=value))
    return tables, rows


def got_key(sym):
    if "roles..Role" in sym and "Display" in sym:
        return "role_fmt"
    for key in list(GOT_HELPERS) + ["memcpy"]:
        if sym == key or sym.endswith(key):
            return key
    raise SystemExit("unbound GOT symbol " + sym)


def resolve(image, data, secs, name, binds):
    tables, raw = relocations(data, secs, name)
    rows = []
    for r in raw:
        sym, kind = r["symbol"], r["type"]
        if kind == 9:
            key = got_key(sym)
            dest = binds[key]
        elif kind == 4:
            if sym == "_Unwind_Resume":
                key = sym
            elif "6update" in sym:
                key = "update"
            else:
                require("6encode" in sym, "unexpected direct call " + sym)
                _, inner = relocations(data, secs, ".text." + sym if not sym.startswith(".text.") else sym)
                require(len(inner) == 1, "encode wrapper shape")
                key = inner[0]["symbol"]
            dest = CALLEES[key]
        elif kind == 2 and r["section"] and r["section"].startswith(".rodata"):
            if "3Req4hash" in r["section"]:
                key, dest = "jump_table", TABLE
            else:
                sec = next(s for s in secs if s["name"] == r["section"])
                text = chunk(data, sec)
                dest = literal(image, text) + r["value"]
                key = "literal:" + text.decode("latin-1")
        else:
            raise SystemExit("unhandled relocation " + repr(r))
        rows.append(dict(offset=r["offset"], type=kind, width=4, addend=r["addend"],
                         binding=key, destination=hex(dest)))
    return tables[name], rows


def place(body, rows, start):
    out = bytearray(body)
    for row in rows:
        off = row["offset"]
        require(out[off:off + 4] == bytes(4), "nonempty RELA field")
        struct.pack_into("<i", out, off, int(row["destination"], 16) + row["addend"] - start - off)
    return bytes(out)


def table_rows(data, secs, name):
    _, raw = relocations(data, secs, name)
    require(len(raw) == 8 and all(r["type"] == 2 and "3Req4hash" in r["symbol"] for r in raw),
            "jump table shape")
    return [dict(offset=r["offset"], type=2, width=4, addend=r["addend"], binding="dispatcher",
                 destination=hex(START)) for r in raw]


def run(crate, image, binds, tmp):
    data, secs, name = build(crate, tmp)
    body, rows = resolve(image, data, secs, name, binds)
    jt_name = ".rodata." + name[len(".text."):]
    jt_body = chunk(data, next(s for s in secs if s["name"] == jt_name))
    return body, rows, jt_body, table_rows(data, secs, jt_name)


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 -B research/work-items/RE-001-i3917-bridge-request-dispatcher/verify.py', '{', ' "function": {', '  "bytes": 3088,', '  "raw_equal_bytes": 3088,', '  "relocation_bytes": 0,', '  "non_relocation_bytes": 3088,', '  "equal_non_relocation_bytes": 3088,', '  "raw_equal": true,', '  "relocation_qualified": true,', '  "raw_difference_offsets": [],', '  "non_relocation_difference_offsets": []', ' },', ' "relocations": 59,', ' "shifts_rejected": 118,', ' "jump_table_equal": true,', ' "negative_control": {', '  "source": "control/probe.rs",', '  "length": 3088,', '  "relocations": 59,', '  "differing_bytes": 74,', '  "first_difference": "0x452681a",', '  "placed_sha256": "9926f254d1c6349ff8bd377f1b3a87a54d8e2046a0cdaec30d9f31ddacd3703e"', ' }', '}', 'exit=0', '', '$ diff probe/probe.rs control/probe.rs', '117,120c117,123', '<             Req::RequestWithdrawal { user: ref u, destination: ref d, usd, nonce } => {', '<                 let (u, d) = (u.clone(), d.clone());', '<                 abi_hash(("requestWithdrawal".to_string(), u, d, usd, nonce))', '<             }', '---', '>             Req::RequestWithdrawal { ref user, ref destination, usd, nonce } => abi_hash((', '>                 "requestWithdrawal".to_string(),', '>                 user.clone(),', '>                 destination.clone(),', '>                 usd,', '>                 nonce,', '>             )),', '', '$ rustc +1.95.0 --version', 'rustc 1.95.0 (59807616e 2026-04-14)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact hash")
    secs = {s["name"]: s for s in sections(image)}
    tb = secs[".text"]["offset"] - secs[".text"]["address"]
    rb = secs[".rodata"]["offset"] - secs[".rodata"]["address"]
    target = image[tb + START:tb + END]
    target_table = image[rb + TABLE:rb + TABLE_END]
    blank = bytearray(image)
    blank[tb + START:tb + END] = bytes(END - START)
    blank[rb + TABLE:rb + TABLE_END] = bytes(TABLE_END - TABLE)
    blank = bytes(blank)
    binds = bindings(blank)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, rows, jt, jrows = run(HERE / "probe", blank, binds, Path(tmp) / "probe")
        cbody, crows, _, _ = run(HERE / "control", blank, binds, Path(tmp) / "control")
    require(len(body) == END - START and len(rows) == NREL, "extent or RELA count")
    raw = compare(body, target, rows)
    placed = place(body, rows, START)
    final = compare(placed, target, [])
    require(raw["relocation_qualified"] and final["raw_equal"], "dispatcher mismatch")
    shifts = 0
    for i, row in enumerate(rows):
        for delta in (-1, 1):
            bad = list(rows)
            bad[i] = dict(row, addend=row["addend"] + delta)
            require(place(body, bad, START) != target, "shift undetected")
            shifts += 1
    jplaced = place(jt, jrows, TABLE)
    require(jplaced == target_table, "jump table mismatch")
    for i, row in enumerate(jrows):
        bad = list(jrows)
        bad[i] = dict(row, addend=row["addend"] + 1)
        require(place(jt, bad, TABLE) != target_table, "table shift undetected")
    require(len(cbody) == len(target), "control length")
    cplaced = place(cbody, crows, START)
    control = dict(source="control/probe.rs", length=len(cbody), relocations=len(crows),
                   differing_bytes=sum(a != b for a, b in zip(cplaced, target)),
                   first_difference=hex(START + next(i for i in range(len(target)) if cplaced[i] != target[i])),
                   placed_sha256=digest(cplaced))
    require(control["differing_bytes"] > 0, "negative control unexpectedly equal")
    lits = sorted({(r["binding"][len("literal:"):], r["destination"]) for r in rows
                   if r["binding"].startswith("literal:")})
    report = dict(sha256=SHA,
                  function=dict(start=hex(START), end=hex(END), length=END - START,
                                object_sha256=digest(body), placed_sha256=digest(placed),
                                relocations=rows, object_comparison=raw, comparison=final,
                                addend_shifts_rejected=shifts),
                  jump_table=dict(start=hex(TABLE), end=hex(TABLE_END), object_sha256=digest(jt),
                                  placed_sha256=digest(jplaced), relocations=jrows, raw_equal=True),
                  literals=[dict(text=t, destination=d) for t, d in lits],
                  got_and_import_bindings={k: hex(v) for k, v in binds.items()},
                  negative_control=control,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    files = {"dispatcher.o.bin": body, "dispatcher.placed.bin": placed,
             "jumptable.o.bin": jt, "jumptable.placed.bin": jplaced,
             "records.json": (json.dumps(report, indent=2) + "\n").encode()}
    for fname, value in files.items():
        path = HERE / fname
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, fname + " drift")
    print(json.dumps(dict(function=final, relocations=len(rows), shifts_rejected=shifts,
                          jump_table_equal=True, negative_control=control), indent=1))


if __name__ == "__main__":
    main()
