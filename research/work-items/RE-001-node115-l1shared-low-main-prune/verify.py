"""RE-001 #3914. Node #115 primary-agent prune. Static ELF comparison only."""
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

START, END = 0x3d97a90, 0x3d97f81
CALLS = [(0x3be8018, 0x3ed36d0), (0x3ed36f0, START)]
LOOKUP, INSERT = 0x4716520, 0x370e9c0
# Displacement offset, ELF type, opcode, target endpoint, compiled symbol.
EXPECTED = [
    (156, 4, "e8", LOOKUP, "12get_index_of17h"),
    (305, 9, "488b1d", 0x64dfb50, "memcmp"),
    (532, 4, "e8", INSERT, "12insert_entry17h"),
    (683, 4, "e8", INSERT, "12insert_entry17h"),
    (763, 4, "e8", LOOKUP, "12get_index_of17h"),
    (986, 9, "ff15", 0x64dfb50, "memcmp"),
    (1238, 9, "ff15", 0x64df568, "memmove"),
    (1261, 4, "e8", 0x63f0a50, "_Unwind_Resume"),
]
CARGO = ["cargo", "+1.95.0", "rustc", "--bin", "main_prune", "--offline",
         "--locked", "--release", "--", "-Ccodegen-units=8", "-Clink-arg=-Wl,--emit-relocs"]


def build(path):
    home = path / "home"
    home.mkdir(parents=True)
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(path / "out"))
    proc = subprocess.run(CARGO, cwd=HERE / "probe", env=env, capture_output=True)
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode())
    data = (path / "out/release/main_prune").read_bytes()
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
    require(raw["equal_non_relocation_bytes"] == 1233, "unmasked bytes")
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


def analyse(data, target, captured):
    elf = Elf(data)
    names = elf.table(".strtab")
    syms = [(names[n:names.index(0, n)].decode(), a, size)
            for n, _, _, _, a, size in struct.iter_unpack("<IBBHQQ", elf.table(".symtab"))]
    (va, size), = [(a, size) for n, a, size in syms if "10retain_mut17h" in n]
    source = elf.read(va, size)
    fields = []
    addresses = {}
    imports = {}
    for a, info, add in struct.iter_unpack("<QQq", elf.table(".rela.text")):
        if not va <= a < va + size:
            continue
        off, kind = a - va, info & 0xffffffff
        name, sym, length = syms[info >> 32]
        pd, td = dest(source, va, off), dest(captured, START, off)
        require(addresses.setdefault(td, pd) == pd, "inconsistent repeated destination")
        if name in ("memcmp", "memmove", "_Unwind_Resume"):
            require(sym == 0, "expected undefined symbol")
            imports[name] = dict(compiled_slot=imported(elf, pd, name),
                                 target_slot=imported(target, td, name))
        else:
            require(pd == sym and length > 0, "direct symbol")
            if td == LOOKUP:
                require("8indexmap3map25IndexMap" in name, "owner lookup")
            if td == INSERT:
                require("VacantEntry" in name and length == 277, "tree entry")
                require(elf.read(pd, 83) == target.read(td, 83), "tree key and entry layout")
        fields.append(dict(offset=off, type=kind, width=4, addend=add, symbol=name,
                           compiled_va=pd, target_va=td, symbol_size=length))
    raw = assess(source, captured, va, fields)
    require(len(addresses) == len(set(addresses.values())) == 5, "distinct destinations")
    require(len(imports) == 3, "missing imports")
    return dict(compiled_start=va, compiled_hex=source.hex(), fields=fields,
                imports=imports, byte_comparison=raw)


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


EXPECTED_OFFLINE_LOG_EXACT = ["rustc 1.95.0 (59807616e 2026-04-14) a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 ['cargo', '+1.95.0', 'rustc', '--bin', 'main_prune', '--offline', '--locked', '--release', '--', '-Ccodegen-units=8', '-Clink-arg=-Wl,--emit-relocs']", 'linked .text 650fff60013046f8ca30234f08e2426c9bec315ebefc02decce2b9dc3b44682e', 'linked .text 650fff60013046f8ca30234f08e2426c9bec315ebefc02decce2b9dc3b44682e', "{'bytes': 1265, 'raw_equal_bytes': 1235, 'relocation_bytes': 32, 'non_relocation_bytes': 1233, 'equal_non_relocation_bytes': 1233, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [156, 157, 158, 159, 305, 306, 307, 308, 532, 533, 534, 683, 684, 685, 763, 764, 765, 766, 986, 987, 988, 989, 1238, 1239, 1240, 1241, 1261, 1262, 1263, 1264], 'non_relocation_difference_offsets': []} rejected 2538", '', 'running 2 tests', 'test tests::multiple_tree_nodes_and_signed_dates ... ok', 'test tests::stable_rows_across_expiry_and_missing_owners ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'test_changed_destination_and_record (test_l1shared_low_main_prune_115.MainPruneTests.test_changed_destination_and_record) ... ok', 'test_complete_comparison (test_l1shared_low_main_prune_115.MainPruneTests.test_complete_comparison) ... ok', 'test_import_identity (test_l1shared_low_main_prune_115.MainPruneTests.test_import_identity) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests in 0.220s', '', 'OK']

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
                                 for p in ("Cargo.lock", "Cargo.toml", "src/main.rs")})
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
