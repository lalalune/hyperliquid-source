"""Rebuild the node 115 epoch pruning of a vote tracker and compare it with every field checked."""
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
STEP, ROLE = 0x368A570, "prune_votes"
PLT, GOT = 4, 9
UNWIND = 0x63F0A50
FREE, CLEANUP = 0x64DF4A0, 0x64DF4C0
# Ordered fields: type, address of the named object or slot, symbol fragment.
# Reviewed in the target disassembly. Every addend is -4.
FIELDS = [
    (PLT, 0x3CECBF0, "9split_off"),
    (GOT, 0x64DF498, "12handle_error"),
    (GOT, 0x64DF480, "_rjem_malloc"),
    (PLT, 0x390C0C0, "10dying_next"),
    (PLT, 0x458C2B0, "VecDeque"),
    (PLT, 0x37C6450, "btree..map..Iter"),
    (PLT, 0x3935FE0, "btree..map..BTreeMap"),
    (PLT, 0x393A980, "8vote_map7release"),
    (PLT, 0x458C2B0, "VecDeque"),
    (GOT, FREE, "_rjem_sdallocx"),
    (GOT, 0x64E8D00, "8grow_one"),
    (PLT, 0x393F900, "8vote_map7release"),
    (PLT, 0x4532250, "drop_in_place$LT$$u5b$$LP$u64$C$bridge..hard_quorum..VoteEntry"),
    (PLT, 0x4532250, "drop_in_place$LT$$u5b$$LP$u64$C$bridge..hard_quorum..VoteEntry"),
    (GOT, FREE, "_rjem_sdallocx"),
    (PLT, 0x4532250, "drop_in_place$LT$$u5b$$LP$u64$C$bridge..hard_quorum..VoteEntry"),
    (GOT, FREE, "_rjem_sdallocx"),
    (GOT, CLEANUP, "16panic_in_cleanup"),
    (PLT, 0x36D44F0, "drop_in_place$LT$bridge..hard_quorum..VoteEntry"),
    (GOT, CLEANUP, "16panic_in_cleanup"),
    (GOT, FREE, "_rjem_sdallocx"),
    (PLT, 0x36D9080, "drop_in_place$LT$vote_map..IntoIter"),
    (GOT, FREE, "_rjem_sdallocx"),
    (PLT, UNWIND, "_Unwind_Resume"),
    (PLT, 0x36D8DF0, "drop_in_place$LT$vote_map..Map"),
    (PLT, UNWIND, "_Unwind_Resume"),
    (GOT, CLEANUP, "16panic_in_cleanup"),
]
SLOTS = {FREE: 0x635DE30, CLEANUP: 0x1680CAB, 0x64DF498: 0x141E264, 0x64DF480: 0x6355830, 0x64E8D00: 0x43BBCD0}
# Direct callees and slot functions, each registered by an earlier packet.
CALLEES = sorted({at for kind, at, _ in FIELDS if kind == PLT and at != UNWIND} | set(SLOTS.values()))


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


def build(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release",
                    "--lib", "--target-dir", str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    objects = {}
    for path in (tmp / "release/deps").glob("bridge_prune_epoch_votes.bridge_prune_epoch_votes.*.rcgu.o"):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        secs, data = sections(raw), tables(raw)
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
        strings = data[".strtab"]

        def symbol(index):
            at, _, _, sec, value, _ = syms[index]
            require(value == 0, "nonzero symbol offset")
            name = strings[at:strings.index(b"\0", at)].decode()
            return name or secs[sec]["name"].removeprefix(".text.")

        for at, info, _, sec, value, _ in syms:
            name = strings[at:strings.index(b"\0", at)].decode()
            if info & 15 != 2 or not sec or name != ROLE:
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


def audit(raw, objects):
    bounds = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}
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
    """Drop symbol hashes, which depend on the checkout path."""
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
                          (HERE / "records.json", stable(json.dumps(report, indent=2, sort_keys=True) + "\n"))]:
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
