"""RE-001 #3914. Resolve the two nonce lookup panic sites at compile time."""
import argparse
import importlib.util
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-001-node115-l1shared-low-nonce-lookup"
spec = importlib.util.spec_from_file_location("lookup", BASE / "verify.py")
lookup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lookup)
Elf, digest, require, dest = lookup.Elf, lookup.digest, lookup.require, lookup.dest
START, END = lookup.START, lookup.END
VENDOR = ROOT / "src/node115-risk-spot-hold-reserve/vendor"
PREFIX = "/home/ubuntu/hl/code_Mainnet/z_vendor"
CRATES = {"indexmap": "2.7.1", "hashbrown": "0.15.2"}


def build(folder):
    home = folder / "cargo"
    home.mkdir(parents=True)
    flags = [f"--remap-path-prefix={VENDOR}/{name}-{version}={PREFIX}/{name}"
             for name, version in CRATES.items()]
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(folder / "out"),
               CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
    result = subprocess.run(lookup.CARGO, cwd=BASE / "probe", env=env, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.decode())
    elf = Elf((folder / "out/release/nonce_lookup").read_bytes())
    print("linked .text", digest(elf.table(".text")), flush=True)
    return elf


def check_location(left, right):
    require(left == right, "full panic path mismatch")
    require(left == f"{PREFIX}/indexmap/src/map/core/entry.rs".encode(), "unexpected path")


def check_helper(offset, left, right):
    # Compare call contracts separately from the lookup window. No helper credit.
    if offset == 37:
        require((len(left), len(right)) == (388, 363), "hash sizes")
        for constant in (0x736f6d6570736575, 0x646f72616e646f6d,
                         0x6c7967656e657261, 0x7465646279746573):
            word = constant.to_bytes(8, "little")
            require(word in left and word in right, "SipHash initialization")
        require(left[39:42] == bytes.fromhex("488b3a") and
                left[103:107] == bytes.fromhex("488b4208") and
                left[164:177] == bytes.fromhex("8b721048ba0000000000000014"), "20-byte key")
        require(right[108:117] == bytes.fromhex("ba140000004889c6e8") and
                dest(right, 0x4717440, 117) == 0x45927a0, "20-byte write")
    elif offset == 111:
        require(len(left) == len(right) == 300 and left[:226] == right[:226], "table probe")
    elif offset == 229:
        require((len(left), len(right)) == (1036, 1041), "insert sizes")
        require(left[:62] == right[:62] and left[340:552] == right[340:552], "insert path")
        require(left[450:454] == bytes.fromhex("48c1e006") and
                left[488:497] == bytes.fromhex("0f114403288b4c2430"), "64-byte row")
    else:
        require(offset in (293, 309) and len(left) == len(right) == 61, "bounds symbol")
        require(all(left[a:b] == right[a:b] for a, b in ((0, 32), (36, 51), (55, 57))),
                "bounds check body")


def analyse(elf, target, fdes):
    names = elf.table(".strtab")
    syms = [(names[n:names.index(0, n)].decode(), a, size, info & 15)
            for n, info, _, _, a, size in struct.iter_unpack("<IBBHQQ", elf.table(".symtab"))]
    (va, size), = [(a, l) for n, a, l, kind in syms if kind == 2 and "Tracker6lookup17h" in n]
    source = elf.read(va, size)
    captured = target.read(START, END - START)
    fields, helpers, endpoints = [], {}, {}
    for a, info, add in struct.iter_unpack("<QQq", elf.table(".rela.text")):
        if not va <= a < va + size:
            continue
        off, kind = a - va, info & 0xffffffff
        name, sym, length, typ = syms[info >> 32]
        pd, td = dest(source, va, off), dest(captured, START, off)
        require(endpoints.setdefault(td, pd) == pd, "inconsistent destinations")
        if kind == 9:
            require(elf.relative(pd) == sym and target.relative(td) == 0x1680cbf, "bounds GOT")
            endpoint = 0x1680cbf
        else:
            require(pd == sym, "symbol address")
            endpoint = td
        if kind == 2:
            require(typ == 1 and length == 24, "Location object")
            left, right = lookup.location(elf, pd), lookup.location(target, td)
            check_location(left, right)
            location = dict(path=left.decode(), count=len(left), line=202, column=26,
                            compiled_string=elf.relative(pd), target_string=target.relative(td))
        else:
            require(typ == 2 and length > 0, "function symbol")
            left = elf.read(sym, length)
            right = target.read(endpoint, fdes[endpoint]["end"] - endpoint)
            check_helper(off, left, right)
            helpers[hex(endpoint)] = dict(compiled_start=sym, compiled_size=length,
                                          target_size=len(right), compiled_sha256=digest(left),
                                          target_sha256=digest(right))
        fields.append(dict(offset=off, type=kind, width=4, addend=add, symbol=name.split(".llvm.")[0],
                           compiled_va=pd, target_va=td, symbol_size=length))
    raw = lookup.assess(source, captured, va, fields)
    require(len(endpoints) == len(set(endpoints.values())) == 5, "distinct destinations")
    return dict(compiled_start=va, compiled_hex=source.hex(), target_hex=captured.hex(),
                fields=fields, helpers=helpers, location=location, byte_comparison=raw)


def replay(saved, fresh):
    # Cargo path dependencies change rustc disambiguators between checkouts.
    # Require identical symbols within the two builds and a one-to-one
    # rename across roots. Keep every address, literal and helper digest.
    names = {}
    for old, new in zip(saved["fields"], fresh["fields"], strict=True):
        a, b = old["symbol"], new["symbol"]
        if a != b:
            for pattern in (r"(_ZN.+17h)[0-9a-f]{16}(E)", r"(anon\.)[0-9a-f]{32}(\.\d+)"):
                x, y = re.fullmatch(pattern, a), re.fullmatch(pattern, b)
                if x and y and x.groups() == y.groups():
                    break
            else:
                raise ValueError("symbol drift")
        require(names.setdefault(a, b) == b, "inconsistent rename")
    require(len(names) == len(set(names.values())), "collapsed symbols")
    renamed = [dict(f, symbol=names[f["symbol"]]) for f in saved["fields"]]
    require(dict(saved, fields=renamed) == fresh, "record drift")


EXPECTED_OFFLINE_LOG_EXACT = ['python3 -B research/work-items/RE-001-node115-l1shared-low-nonce-entry/verify.py --write', "RE-001-node115-l1shared-low-nonce-entry rustc 1.95.0 (59807616e 2026-04-14) a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 ['cargo', '+1.95.0', 'rustc', '--bin', 'nonce_lookup', '--offline', '--locked', '--release', '--', '-Ccodegen-units=4', '-Clink-arg=-Wl,--emit-relocs'] {'indexmap': '2.7.1', 'hashbrown': '0.15.2'} /home/ubuntu/hl/code_Mainnet/z_vendor", 'linked .text f417920ea4b8ae00aa12335dcb4bb5c3dc12e8219d93e5014ea72ea7f34c3575', 'linked .text f417920ea4b8ae00aa12335dcb4bb5c3dc12e8219d93e5014ea72ea7f34c3575', "{'bytes': 313, 'raw_equal_bytes': 286, 'relocation_bytes': 28, 'non_relocation_bytes': 285, 'equal_non_relocation_bytes': 285, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [37, 38, 39, 111, 112, 113, 114, 229, 230, 231, 232, 284, 285, 286, 287, 293, 294, 295, 296, 300, 301, 302, 303, 309, 310, 311, 312], 'non_relocation_difference_offsets': []} rejected 633", "both Locations {'path': '/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core/entry.rs', 'count': 68, 'line': 202, 'column': 26, 'compiled_string': 112207, 'target_string': 4503366}", 'empty CARGO_HOME cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-node115-l1shared-low-nonce-lookup/probe/Cargo.toml', '', 'running 2 tests', 'test creates_only_missing_rows ... ok', 'test nonce_keys_are_raw_addresses ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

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
    require(digest(data) == lookup.sweep.SHA, "target digest")
    target = Elf(data)
    fdes = {r["start"]: r for r in lookup.sweep.eh_frame_records(data, target.secs)[1]}
    require(fdes[START]["end"] == END and target.relative(0x64e7ee8) == START, "FDE and slot")
    print(HERE.name, version, lookup.sweep.SHA, lookup.CARGO, CRATES, PREFIX, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "one")
        second = build(Path(tmp) / "two")
    require(first.table(".text") == second.table(".text"), "text drift")
    result = analyse(first, target, fdes)
    require(result == analyse(second, target, fdes), "record drift")
    result.update(target_sha256=lookup.sweep.SHA, fde=fdes[START], compiler=version,
                  cargo=lookup.CARGO, builds=2, text_sha256=digest(first.table(".text")),
                  remapped_crates=CRATES, prefix=PREFIX,
                  source_hashes={p: digest((BASE / p).read_bytes()) for p in
                                 ("verify.py", "probe/Cargo.lock", "probe/Cargo.toml", "probe/src/main.rs")})
    result["mutations_rejected"] = lookup.mutations(result)
    print(result["byte_comparison"], "rejected", result["mutations_rejected"])
    print("both Locations", result["location"])
    body = bytes.fromhex(result["compiled_hex"])
    path = HERE / "records.json"
    if args.write:
        path.write_text(json.dumps(result, indent=2) + "\n")
        (HERE / "body.bin").write_bytes(body)
    else:
        require((HERE / "body.bin").read_bytes() == body, "compiled body drift")
        replay(json.loads(path.read_bytes()), result)


if __name__ == "__main__":
    main()
