"""Rebuild the node 115 set collect 0x53485b0 and compare it with every field checked.

  verify.py            two clean builds; fail on any drift from body.bin and records.json
  verify.py --write    write those two files
  verify.py --before   also require that no registered window touches the function
"""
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
FLAGS = ["-Csave-temps", "-Cllvm-args=-import-instr-limit=60", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
START, SIZE = 0x53485B0, 410
# the call instructions of the three callers
CALLERS = {0x5373E40: 0x5374295, 0x5374B70: 0x5374FC5, 0x5373810: 0x53738EA}
PLT, GOT = 4, 9
# type, function in the target (behind the slot for GOT), slot, symbol fragment; every addend is -4
FIELDS = [(PLT, 0x5B81970, None, "3Vec|Vec$LT$T"), (GOT, None, 0x64DF480, "_rjem_malloc"),
          (PLT, 0x4D079A0, None, "btree6append"), (GOT, None, 0x64DF4A0, "_rjem_sdallocx"),
          (PLT, 0x53F0100, None, "insertion_sort_shift_left"), (GOT, None, 0x64DF490, "handle_alloc_error"),
          (GOT, None, 0x64E4E18, "driftsort_main"), (GOT, None, 0x64DF4A0, "_rjem_sdallocx"),
          (PLT, 0x63F0A50, None, "_Unwind_Resume")]


def build(tmp):
    env = dict(os.environ, CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release", "--lib", "--target-dir",
                    str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    found = []
    for path in (Path(tmp) / "release/deps").glob("hash_set_collect.hash_set_collect.*.rcgu.o"):
        raw = path.read_bytes()
        secs = sections(raw)
        data = {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in secs}
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))

        def text(at):
            return data[".strtab"][at:data[".strtab"].index(b"\0", at)].decode()

        for at, info, _, sec, value, size in syms:
            if info & 15 != 2 or size != SIZE or "BTreeSet" not in text(at) or "from_iter" not in text(at):
                continue
            section = secs[sec]["name"]
            require(value == 0 and info >> 4 == 0 and section == ".text." + text(at), "local function in its own section")
            rows = [dict(offset=off, width=4, kind=i & 0xFFFFFFFF, addend=add,
                         symbol=text(syms[i >> 32][0]) or secs[syms[i >> 32][3]]["name"].removeprefix(".text."))
                    for off, i, add in struct.iter_unpack("<QQq", data[".rela" + section])]
            found.append((data[section], sorted(rows, key=lambda r: r["offset"])))
    (result,) = found
    return result


def validate(code, body, rows):
    require(len(code) == len(body) == SIZE and len(rows) == len(FIELDS), "extent or field count")
    for row, (kind, function, slot, role) in zip(rows, FIELDS):
        off = row["offset"]
        require((row["kind"], row["addend"]) == (kind, -4) and any(r in row["symbol"] for r in role.split("|")), "field")
        require(body[off:off + 4] == bytes(4), "placed operand")
        require(START + off + 4 + struct.unpack_from("<i", code, off)[0] == (slot or function), "destination")
    result = compare(body, code, rows)
    require(result["relocation_qualified"], "instruction mismatch")
    return result


def rejected(*args):
    try:
        validate(*args)
    except ValueError:
        return
    raise AssertionError("change accepted")


EXPECTED_OFFLINE_LOG_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'rustc 1.95.0 (59807616e 2026-04-14) two clean offline locked builds agree', '0x53485b0 376/410 raw, 374/374 outside RELA; 9 fields and 3 call sites checked; rejected 410 flips, 9 omissions, 9 redirects; 0 window(s) here', '', 'running 2 tests', '..', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "artifact digest")
    secs = {s["name"]: s for s in sections(raw)}

    def read(va, size, name=".text"):
        at = secs[name]["offset"] + va - secs[name]["address"]
        return raw[at:at + size]

    ends = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}
    require(ends[START] == START + SIZE, "FDE")
    for caller, site in CALLERS.items():
        call = read(site, 5)
        require(caller < site < ends[caller] and call[0] == 0xE8
                and site + 5 + struct.unpack_from("<i", call, 1)[0] == START, "caller")
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as a, tempfile.TemporaryDirectory(dir=ROOT / "work") as b:
        (body, rows), second = build(a), build(b)
    require((body, rows) == second, "two clean builds disagree")
    code = read(START, SIZE)
    result = validate(code, body, rows)
    for i, row in enumerate(rows):
        rejected(code, body, rows[:i] + rows[i + 1:])
        moved = bytearray(code)
        struct.pack_into("<i", moved, row["offset"], struct.unpack_from("<i", code, row["offset"])[0] + 8)
        rejected(moved, body, rows)
    for i in range(SIZE):
        rejected(code, body[:i] + bytes([body[i] ^ 1]) + body[i + 1:], rows)
    windows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    known = {w["start"] for w in windows}
    require(all(f in known for _, f, _, role in FIELDS if f and role != "_Unwind_Resume"), "callee without a window")
    hits = [w for w in windows if w["start"] < START + SIZE and START < w["end"]]
    if "--before" in sys.argv:
        require(not hits, "already covered")
    record = dict(sha256=SHA, start=START, end=START + SIZE, flags=FLAGS, source_body_sha256=digest(body),
                  target_sha256=digest(code), relocations=rows, comparison=result)
    # symbol hashes depend on the checkout path
    out = re.sub(r"17h[0-9a-f]{16}E", "17h<path-hash>E", json.dumps(record, indent=1) + "\n").encode()
    for path, content in ((HERE / "body.bin", body), (HERE / "records.json", out)):
        if "--write" in sys.argv:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    print("node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(), "two clean offline locked builds agree")
    print(hex(START), f"{result['raw_equal_bytes']}/{SIZE} raw, {result['equal_non_relocation_bytes']}/"
          f"{result['non_relocation_bytes']} outside RELA; {len(rows)} fields and {len(CALLERS)} call sites checked; "
          f"rejected {SIZE} flips, {len(rows)} omissions, {len(rows)} redirects;", len(hits), "window(s) here")


if __name__ == "__main__":
    main()
