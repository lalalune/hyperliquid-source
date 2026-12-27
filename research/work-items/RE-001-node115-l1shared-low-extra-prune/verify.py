"""RE-001 #3914. Node #115 extra-agent prune. Static ELF comparison only."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-001-node115-l1shared-low-nonce-sweep/verify.py"
spec = importlib.util.spec_from_file_location("nonce_sweep", BASE)
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)
Elf, digest, require, dest = sweep.Elf, sweep.digest, sweep.require, sweep.destination

START, END = 0x3da7d60, 0x3da8138
CALLS = [[0x3be8064, 0x3ed3100], [0x3ed3120, 0x3d97260],
         [0x3d97296, START], [0x3d9732b, START]]
LOOKUP, FOLD = 0x4716520, 0x3d3a760
GROW, DEALLOC, ERROR, MALLOC = 0x64e9588, 0x64df4a0, 0x64df498, 0x64df480
EXPECTED = [
    (36, 4, "e8", LOOKUP, "12get_index_of17h"),
    (211, 9, "ff15", GROW, "8grow_one17h"),
    (265, 9, "ff15", DEALLOC, "_rjem_sdallocx"),
    (444, 9, "ff15", GROW, "8grow_one17h"),
    (505, 9, "ff15", DEALLOC, "_rjem_sdallocx"),
    (607, 9, "ff15", ERROR, "12handle_error"),
    (658, 9, "ff15", MALLOC, "_rjem_malloc"),
    (856, 4, "e8", FOLD, "4fold17h"),
    (888, 9, "ff15", ERROR, "12handle_error"),
    (929, 9, "ff15", 0x64df568, "memmove"),
    (972, 9, "ff15", DEALLOC, "_rjem_sdallocx"),
    (980, 4, "e8", 0x63f0a50, "_Unwind_Resume"),
]
CARGO = ["cargo", "+1.95.0", "rustc", "--bin", "extra_prune", "--offline",
         "--locked", "--release", "--", "-Ccodegen-units=16", "-Clink-arg=-Wl,--emit-relocs"]


def build(path):
    home = path / "home"
    home.mkdir(parents=True)
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(path / "out"))
    proc = subprocess.run(CARGO, cwd=HERE / "probe", env=env, capture_output=True)
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode())
    data = (path / "out/release/extra_prune").read_bytes()
    print("linked .text", digest(Elf(data).table(".text")), flush=True)
    return data


def assess(source, captured, va, fields):
    require(len(source) == len(captured) == END - START, "extent")
    require(len(fields) == len(EXPECTED), "relocation inventory")
    for f, (o, kind, op, td, name) in zip(fields, EXPECTED):
        opcode = bytes.fromhex(op)
        require(f["width"] == 4 and (f["offset"], f["type"], f["addend"]) == (o, kind, -4), "field kind")
        for code, base, expected in ((source, va, f["compiled_va"]), (captured, START, td)):
            require(code[o-len(opcode):o] == opcode and dest(code, base, o) == expected,
                    "operand destination")
        require(name in f["symbol"] and f["target_va"] == td, "symbol or target")
    raw = sweep.compare(source, captured, fields)
    require(raw["equal_non_relocation_bytes"] == 936, "unmasked bytes")
    return raw



def imported(elf, va, name):
    plt = name == "_Unwind_Resume"
    if plt:
        stub = elf.read(va, 6)
        require(stub[:2] == b"\xff\x25", "PLT jump")
        va = dest(stub, va, 2)
    entries = struct.iter_unpack("<QQq", elf.table(".rela.plt" if plt else ".rela.dyn"))
    (info, add), = [(i, v) for a, i, v in entries if a == va]
    require((info & 0xffffffff, add) == (7 if plt else 6, 0), "dynamic relocation")
    n, _, _, section, _, _ = struct.unpack_from("<IBBHQQ", elf.table(".dynsym"), 24*(info >> 32))
    actual = elf.table(".dynstr")[n:].split(b"\0", 1)[0].decode()
    require(section == 0 and actual == name, "wrong dynamic symbol")
    return va


def symbols(elf):
    names = elf.table(".strtab")
    return [(names[n:names.index(0, n)].decode(), a, size)
            for n, _, _, _, a, size in struct.iter_unpack("<IBBHQQ", elf.table(".symtab"))]


def diagnostic(elf, target, pd, td, size, target_size):
    left, right = elf.read(pd, size), target.read(td, target_size)
    refs = [dict(offset=a-pd, type=i & 0xffffffff, width=4, addend=v)
            for a, i, v in struct.iter_unpack("<QQq", elf.table(".rela.text"))
            if pd <= a < pd+size]
    result = dict(compiled_start=pd, target_start=td, compiled_hex=left.hex(),
                  target_hex=right.hex(), compiled_fields=refs)
    if size == target_size:
        result["comparison"] = sweep.compare(left, right, refs)
    return result


def helper(elf, target, sym, size, td, name, syms):
    # These are destination checks, not transitive helper identity credit.
    if td == LOOKUP:
        require("8indexmap3map25IndexMap" in name and size == 419, "owner lookup")
        require(elf.read(sym, 38) == target.read(td, 38), "lookup prefix")
        return diagnostic(elf, target, sym, td, size, 421)
    if td == FOLD:
        require("IntoIter" in name and size == 459, "address fold")
        result = diagnostic(elf, target, sym, td, size, size)
        require(result["comparison"]["relocation_qualified"], "fold body")
        return result
    endpoint = {GROW: 0x43bc600, DEALLOC: 0x635de30,
                ERROR: 0x141e264, MALLOC: 0x6355830}[td]
    require(target.relative(td) == endpoint, "target GOT identity")
    if td == GROW:
        require("RawVec" in name and size == 48, "growth symbol")
        left, right = elf.read(sym, size), target.read(endpoint, 100)
        require(left[4:14] == bytes.fromhex("ba01000000b914000000") and
                right[38:50] == bytes.fromhex("41b80100000041b914000000"), "address layout")
        require(left[14] == 0xe8 and right[53] == 0xe8, "growth calls")
        grow, = [v for n,v,l in syms if "14grow_amortized17h" in n and v == dest(left, sym, 15)]
        require(bytes.fromhex("41be04000000") in elf.read(grow, 96) and
                bytes.fromhex("41be04000000") in right, "minimum capacity")
        return diagnostic(elf, target, sym, endpoint, size, 100)
    if td == DEALLOC:
        left, right = elf.read(sym, 64), target.read(endpoint, 64)
        require(left.startswith(bytes.fromhex("f30f1efa4989f94881fe00100000")) and
                left[20:22] == b"\x85\xd2", "compiled sdallocx contract")
        require(right.startswith(bytes.fromhex("f30f1efa4881fe00100000")) and
                right[17:19] == b"\x85\xd2" and
                right[25:31] == bytes.fromhex("f7c7ff0f0000"), "target sdallocx contract")
        return diagnostic(elf, target, sym, endpoint, size, 165)
    if td == MALLOC:
        for code in (elf.read(sym, 64), target.read(endpoint, 64)):
            require(code.startswith(bytes.fromhex("f30f1efa4881ff00100000")) and
                    bytes.fromhex("488d4707") in code and
                    bytes.fromhex("644c8b9138030000") in code, "jemalloc malloc contract")
        return diagnostic(elf, target, sym, endpoint, size, 194)
    require(size == 21 and "raw_vec12handle_error" in name, "raw vector error")
    result = diagnostic(elf, target, sym, endpoint, size, 21)
    require(result["comparison"]["relocation_qualified"], "error dispatch body")
    children = []
    for off, fragment, child_target in [(11, "17capacity_overflow", 0x141e280),
                                         (17, "18handle_alloc_error", 0x141e251)]:
        left, right = elf.read(sym, size), target.read(endpoint, size)
        require(left[off-2:off] == right[off-2:off] == b"\xff\x15", "error indirect call")
        child = elf.relative(dest(left, sym, off))
        require(target.relative(dest(right, endpoint, off)) == child_target, "error dispatch destination")
        (cn, ca, length), = [s for s in syms if fragment in s[0] and s[1] == child]
        children.append(dict(compiled=ca, target=child_target, symbol=cn))
    result["children"] = children
    return result


def analyse(data, target, captured):
    elf = Elf(data)
    syms = symbols(elf)
    (va, size), = [(a, size) for n, a, size in syms if "retain_in_order28_" in n]
    require(size == END-START, "compiled extent")
    source = elf.read(va, size)
    fields, addresses, imports, helpers = [], {}, {}, {}
    for a, info, add in struct.iter_unpack("<QQq", elf.table(".rela.text")):
        if not va <= a < va + size:
            continue
        off, kind = a - va, info & 0xffffffff
        name, sym, length = syms[info >> 32]
        pd, td = dest(source, va, off), dest(captured, START, off)
        require(addresses.setdefault(td, pd) == pd, "inconsistent repeated destination")
        if name in ("memmove", "_Unwind_Resume"):
            require(sym == 0, "expected undefined symbol")
            imports[name] = dict(compiled_slot=imported(elf, pd, name),
                                 target_slot=imported(target, td, name))
        else:
            require(length > 0, "defined helper")
            require((pd == sym) if kind == 4 else (kind == 9 and elf.relative(pd) == sym),
                    "compiled symbol destination")
            if hex(td) not in helpers:
                helpers[hex(td)] = helper(elf, target, sym, length, td, name, syms)
        fields.append(dict(offset=off, type=kind, width=4, addend=add, symbol=name,
                           compiled_va=pd, target_va=td, symbol_size=length))
    raw = assess(source, captured, va, fields)
    require(len(addresses) == len(set(addresses.values())) == 8, "distinct destinations")
    require(len(imports) == 2, "missing imports")
    return dict(compiled_start=va, compiled_hex=source.hex(), fields=fields,
                imports=imports, helpers=helpers, byte_comparison=raw)


def mutations(record):
    a, b = bytes.fromhex(record["compiled_hex"]), bytes.fromhex(record["target_hex"])
    count = 0

    def reject(left, right, fields):
        nonlocal count
        try:
            assess(left, right, record["compiled_start"], fields)
        except ValueError:
            count += 1
        else:
            raise ValueError("missed corruption")

    for i in range(len(a)):
        for side in range(2):
            pair = [bytearray(a), bytearray(b)]
            pair[side][i] ^= 1
            reject(*pair, record["fields"])
    for i, f in enumerate(record["fields"]):
        fields = record["fields"].copy()
        fields[i] = dict(f, type=0)
        reject(a, b, fields)
    return count


EXPECTED_OFFLINE_LOG_SHA256 = '5de62403a779fe46b50385b8f8aeb7e4d2bee6078b290ca472c9ab0033565c22'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "version")
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == sweep.SHA, "target digest")
    target = Elf(data)
    fde, = [r for r in sweep.eh_frame_records(data, target.secs)[1] if r["start"] == START]
    require(fde["end"] == END, "target FDE")
    for caller, endpoint in CALLS:
        call = target.read(caller, 5)
        require(call[0] == 0xe8 and dest(call, caller, 1) == endpoint, "caller")
    # Independent owner-set query sites in the link and extra-agent passes.
    for site in (0x3d97443, 0x3da7d83):
        call = target.read(site, 5)
        require(call[0] == 0xe8 and dest(call, site, 1) == LOOKUP, "owner query")
    captured = target.read(START, END - START)
    print(version, sweep.SHA, CARGO, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "one")
        second = build(Path(tmp) / "two")
    require(Elf(first).table(".text") == Elf(second).table(".text"), "text drift")
    result = analyse(first, target, captured)
    require(result == analyse(second, target, captured), "record drift")
    result.update(target_hex=captured.hex(), target_sha256=sweep.SHA, fde=fde,
                  compiler=version, cargo=CARGO, builds=2, calls=CALLS,
                  source_hashes={p: digest((HERE / "probe" / p).read_bytes())
                                 for p in ("Cargo.lock", "Cargo.toml", "src/main.rs", "src/lib.rs")})
    result["mutations_rejected"] = mutations(result)
    print(result["byte_comparison"], "rejected", result["mutations_rejected"])
    body = bytes.fromhex(result["compiled_hex"])
    result["text_sha256"] = digest(Elf(first).table(".text"))
    binary = HERE / "body.bin"
    path = HERE / "records.json"
    if args.write:
        binary.write_bytes(body)
        path.write_text(json.dumps(result, indent=2) + "\n")
    else:
        require(binary.read_bytes() == body, "compiled body drift")
        require(json.loads(path.read_bytes()) == result, "record drift")


if __name__ == "__main__":
    main()
