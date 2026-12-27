"""RE-001 #3914. Unregistered node #115 nonce lookup. Preserve both Location mismatches."""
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
START, END = 0x3be7e80, 0x3be7fb9
# Offset, ELF kind, opcode, target endpoint, expected probe symbol part.
EXPECTED = [
    (37, 4, "e8", 0x4717440, "4hash17h"),
    (111, 4, "e8", 0x3ee6e80, "4find17h"),
    (229, 4, "e8", 0x3ec72b0, "13insert_unique17h"),
    (284, 2, "488d15", 0x6493b60, "anon."),
    (293, 9, "ff15", 0x64df620, "panic_bounds_check"),
    (300, 2, "488d15", 0x6493b60, "anon."),
    (309, 9, "ff15", 0x64df620, "panic_bounds_check"),
]
CARGO = ["cargo", "+1.95.0", "rustc", "--bin", "nonce_lookup", "--offline",
         "--locked", "--release", "--", "-Ccodegen-units=4", "-Clink-arg=-Wl,--emit-relocs"]


def build(path):
    home = path / "home"
    home.mkdir(parents=True)
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(path / "out"))
    proc = subprocess.run(CARGO, cwd=HERE / "probe", env=env, capture_output=True)
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode())
    data = (path / "out/release/nonce_lookup").read_bytes()
    print("linked .text", digest(Elf(data).table(".text")), flush=True)
    return data


def location(elf, va):
    count, line, column = struct.unpack("<QII", elf.read(va + 8, 16))
    path = elf.read(elf.relative(va), count)
    require(path.endswith(b"/src/map/core/entry.rs") and (line, column) == (202, 26),
            "unexpected panic source")
    return path


def assess(source, captured, va, fields):
    require(len(source) == len(captured) == END - START, "extent")
    require(len(fields) == len(EXPECTED), "relocation inventory")
    for f, (o, kind, op, td, name) in zip(fields, EXPECTED):
        opcode = bytes.fromhex(op)
        require((f["offset"], f["type"], f["addend"]) == (o, kind, -4), "field kind")
        for code, base, expected in ((source, va, f["compiled_va"]), (captured, START, td)):
            require(code[o-len(opcode):o] == opcode and dest(code, base, o) == expected,
                    "operand destination")
        require(name in f["symbol"] and f["target_va"] == td, "symbol or target")
    raw = sweep.compare(source, captured, fields)
    require(raw["equal_non_relocation_bytes"] == 285, "unmasked bytes")
    return raw


def analyse(data, target, captured):
    elf = Elf(data)
    names = elf.table(".strtab")
    syms = [(names[n:names.index(0, n)].decode(), a, size)
            for n, _, _, _, a, size in struct.iter_unpack("<IBBHQQ", elf.table(".symtab"))]
    (va, size), = [(a, size) for n, a, size in syms if "Tracker6lookup17h" in n]
    source = elf.read(va, size)
    fields = []
    got = {}
    locations = []
    for a, info, add in struct.iter_unpack("<QQq", elf.table(".rela.text")):
        if not va <= a < va + size:
            continue
        off, kind = a - va, info & 0xffffffff
        name, sym, length = syms[info >> 32]
        pd, td = dest(source, va, off), dest(captured, START, off)
        if kind == 9:
            require(elf.relative(pd) == sym and target.relative(td) == 0x1680cbf, "bounds GOT")
            got = dict(compiled=sym, target=0x1680cbf)
        else:
            require(pd == sym, "relocation symbol")
        if kind == 2:
            left, right = location(elf, pd), location(target, td)
            require(left != right, "expected path discrepancy needs fresh review")
            locations.append(off)
        fields.append(dict(offset=off, type=kind, addend=add, symbol=name.split(".llvm.")[0],
                           compiled_va=pd, target_va=td, symbol_size=length))
    raw = assess(source, captured, va, fields)
    require(locations == [284, 300], "both locations must remain unresolved")
    return dict(compiled_start=va, compiled_hex=source.hex(), fields=fields,
                unresolved_location_offsets=locations, bounds=got, byte_comparison=raw)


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


EXPECTED_OFFLINE_LOG_EXACT = ["rustc 1.95.0 (59807616e 2026-04-14) a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 ['cargo', '+1.95.0', 'rustc', '--bin', 'nonce_lookup', '--offline', '--locked', '--release', '--', '-Ccodegen-units=4', '-Clink-arg=-Wl,--emit-relocs']", 'linked .text fa23291d552e6d8f18ece344673192dea1bf33b8f20c59dbb206715fbd78875a', 'linked .text fa23291d552e6d8f18ece344673192dea1bf33b8f20c59dbb206715fbd78875a', "{'bytes': 313, 'raw_equal_bytes': 286, 'relocation_bytes': 28, 'non_relocation_bytes': 285, 'equal_non_relocation_bytes': 285, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [37, 38, 39, 111, 112, 113, 114, 229, 230, 231, 232, 284, 285, 286, 287, 293, 294, 295, 296, 300, 301, 302, 303, 309, 310, 311, 312], 'non_relocation_difference_offsets': []} rejected 633", 'NO CREDIT: two panic Location operands reference a different source path', 'cargo +1.95.0 test --offline --locked (empty CARGO_HOME, probe/Cargo.toml)', 'test creates_only_missing_rows ... ok', 'test nonce_keys_are_raw_addresses ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'test_partial (test_l1shared_low_nonce_lookup_115.LookupTests.test_partial) ... ok']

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
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "version")
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == sweep.SHA, "target digest")
    target = Elf(data)
    fde, = [r for r in sweep.eh_frame_records(data, target.secs)[1] if r["start"] == START]
    require(fde["end"] == END and target.relative(0x64e7ee8) == START, "FDE and admission slot")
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
                  compiler=version, cargo=CARGO, builds=2, eligible_for_registration=False,
                  source_hashes={p: digest((HERE / "probe" / p).read_bytes())
                                 for p in ("Cargo.lock", "Cargo.toml", "src/main.rs")})
    result["mutations_rejected"] = mutations(result)
    print(result["byte_comparison"], "rejected", result["mutations_rejected"])
    print("NO CREDIT: two panic Location operands reference a different source path")
    path = HERE / "records.json"
    if args.write:
        path.write_text(json.dumps(result, indent=2) + "\n")
    else:
        require(json.loads(path.read_bytes()) == result, "record drift")


if __name__ == "__main__":
    main()
