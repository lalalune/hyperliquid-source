"""RE-001 #3914. Node #115 pending-agent expiry. Static ELF comparison only."""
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

START, END = 0x3d96e50, 0x3d97260
CALLS = [[0x3be86a7, 0x3ed2e10], [0x3ed2e30, START]]
LOWER, NEXT, FOLD, DROP = 0x35c0cf0, 0x39139b0, 0x3d3a760, 0x392ffe0
# Displacement offset, ELF type, opcode, target endpoint, compiled symbol.
EXPECTED = [
    (227, 4, "e8", LOWER, "11lower_bound17h"),
    (303, 4, "e8", NEXT, "ExtractIfInner"),
    (391, 4, "e8", FOLD, "4fold17h"),
    (447, 4, "e8", DROP, "4drop17h"),
    (684, 4, "e8", LOWER, "11lower_bound17h"),
    (751, 4, "e8", NEXT, "ExtractIfInner"),
    (842, 4, "e8", FOLD, "4fold17h"),
    (863, 4, "e8", DROP, "4drop17h"),
    (930, 9, "ff15", 0x64df4a0, "_rjem_sdallocx"),
    (972, 9, "ff15", 0x64df568, "memmove"),
    (992, 4, "e8", 0x63f0a50, "_Unwind_Resume"),
    (1028, 9, "ff15", 0x64df4a0, "_rjem_sdallocx"),
    (1036, 4, "e8", 0x63f0a50, "_Unwind_Resume"),
]
CARGO = ["cargo", "+1.95.0", "rustc", "--bin", "pending_prune", "--offline",
         "--locked", "--release", "--", "-Ccodegen-units=16", "-Clink-arg=-Wl,--emit-relocs"]


def build(path):
    home = path / "home"
    home.mkdir(parents=True)
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(path / "out"))
    proc = subprocess.run(CARGO, cwd=HERE / "probe", env=env, capture_output=True)
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode())
    data = (path / "out/release/pending_prune").read_bytes()
    print("linked .text", digest(Elf(data).table(".text")), flush=True)
    return data


def assess(source, captured, va, fields, start=START, end=END, expected_fields=EXPECTED):
    require(len(source) == len(captured) == end - start, "extent")
    require(len(fields) == len(expected_fields), "relocation inventory")
    for f, (o, kind, op, td, name) in zip(fields, expected_fields):
        opcode = bytes.fromhex(op)
        require(f["width"] == 4 and (f["offset"], f["type"], f["addend"]) == (o, kind, -4), "field kind")
        for code, base, expected in ((source, va, f["compiled_va"]), (captured, start, td)):
            require(code[o-len(opcode):o] == opcode and dest(code, base, o) == expected,
                    "operand destination")
        require(name in f["symbol"] and f["target_va"] == td, "symbol or target")
    raw = sweep.compare(source, captured, fields)
    require(raw["equal_non_relocation_bytes"] == end - start - 4*len(fields), "unmasked bytes")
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



def check_helper(elf, target, pd, td, length):
    # Helper differences are retained as diagnostics, outside the credited window.
    sizes = {LOWER: (548, 0), NEXT: (592, 0), FOLD: (459, 0), DROP: (849, 14), REMOVE: (669, 0)}
    require(td in sizes and length == sizes[td][0], "tree helper size")
    a, b = elf.read(pd, length), target.read(td, length)
    refs = [dict(offset=i-pd, width=4, type=j & 0xffffffff, addend=k)
            for i, j, k in struct.iter_unpack("<QQq", elf.table(".rela.text"))
            if pd <= i < pd+length]
    delta = [i for i in range(length) if a[i] != b[i] and
             not any(f["offset"] <= i < f["offset"]+4 for f in refs)]
    require(len(delta) == sizes[td][1], "helper discrepancy changed")
    if td == NEXT:
        # Signed date >, unsigned seconds >, unsigned nanos >. Equality extracts.
        for code, day, sec, ns in ((a, 0x96, 0xa4, 0xb2), (b, 0x96, 0xa4, 0xb2)):
            require(code[day+1:day+3] == b"\x0f\x9f" and
                    code[sec+1:sec+3] == b"\x0f\x97" and code[ns] == 0x77,
                    "inclusive pending deadline")
    if td == DROP:
        require(a[42:48] == b[42:48] == bytes.fromhex("41bf70010000"), "node stride")
        require(a[67:75] == bytes.fromhex("b8000000004889df") and
                b[67:75] == bytes.fromhex("4889dfb800000000"), "drop scheduling")
    return dict(compiled_sha256=digest(a), target_sha256=digest(b),
                compiled_fields=refs, non_relocation_differences=delta)


REMOVE, GROW_SLOT = 0x35bcbf0, 0x64e9588
ITER_FIELDS = [(443, 9, "ff15", GROW_SLOT, "8grow_one17h"),
               (529, 4, "e8", REMOVE, "18remove_kv_tracking17h")]
ITER_ARGS = (NEXT, NEXT+592, ITER_FIELDS)


def iterator(elf, target, va, syms):
    source, captured = elf.read(va, 592), target.read(NEXT, 592)
    fields = []
    checks = {}
    for a, info, add in struct.iter_unpack("<QQq", elf.table(".rela.text")):
        if not va <= a < va+592:
            continue
        off, kind = a-va, info & 0xffffffff
        name, sym, length = syms[info >> 32]
        pd, td = dest(source, va, off), dest(captured, NEXT, off)
        if off == 443:
            require(elf.relative(pd) == sym and target.relative(td) == 0x43bc600,
                    "address growth GOT")
            require("RawVec" in name and length == 48, "growth symbol")
            left, right = elf.read(sym, length), target.read(0x43bc600, 100)
            require(left[4:14] == bytes.fromhex("ba01000000b914000000") and
                    right[38:50] == bytes.fromhex("41b80100000041b914000000"), "address layout")
            require(left[14] == 0xe8 and right[53] == 0xe8, "growth calls")
            grow, = [v for n,v,l in syms if "14grow_amortized17h" in n and v == dest(left, sym, 15)]
            require(bytes.fromhex("41be04000000") in elf.read(grow, 96) and
                    bytes.fromhex("41be04000000") in right, "minimum capacity")
            checks["growth"] = dict(compiled=sym, target=0x43bc600, amortized=grow,
                                    compiled_hex=left.hex(), target_hex=right.hex())
        elif off == 529:
            require(pd == sym and td == REMOVE and "btree6remove" in name, "remove entry")
            checks["remove"] = check_helper(elf, target, pd, td, length)
        fields.append(dict(offset=off, type=kind, width=4, addend=add, symbol=name,
                           compiled_va=pd, target_va=td, symbol_size=length))
    raw = assess(source, captured, va, fields, *ITER_ARGS)
    return dict(compiled_start=va, compiled_hex=source.hex(), target_hex=captured.hex(),
                fields=fields, helpers=checks, byte_comparison=raw)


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
    helpers = {}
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
        elif name == "_rjem_sdallocx":
            require(elf.relative(pd) == sym and target.relative(td) == sweep.DEALLOC,
                    "sdallocx GOT resolution")
            entries = (elf.read(sym, 33), target.read(sweep.DEALLOC, 33))
            require(all(bytes.fromhex("4881fe00100000") in e and b"\x85\xd2" in e
                        for e in entries), "sdallocx contract")
            imports[name] = dict(compiled=sym, target=sweep.DEALLOC)
        else:
            require(pd == sym and length > 0, "direct symbol")
            if hex(td) not in helpers:
                helpers[hex(td)] = check_helper(elf, target, pd, td, length)
        fields.append(dict(offset=off, type=kind, width=4, addend=add, symbol=name,
                           compiled_va=pd, target_va=td, symbol_size=length))
    raw = assess(source, captured, va, fields)
    require(len(addresses) == len(set(addresses.values())) == 7, "distinct destinations")
    require(len(imports) == 3, "missing imports")
    return dict(compiled_start=va, compiled_hex=source.hex(), fields=fields,
                imports=imports, helpers=helpers, byte_comparison=raw,
                iterator=iterator(elf, target, addresses[NEXT], syms))


def mutations(record, *args):
    a, b = bytes.fromhex(record["compiled_hex"]), bytes.fromhex(record["target_hex"])
    count = 0

    def reject(left, right, fields):
        nonlocal count
        try:
            assess(left, right, record["compiled_start"], fields, *args)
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


EXPECTED_OFFLINE_LOG_EXACT = ["rustc 1.95.0 (59807616e 2026-04-14) a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 ['cargo', '+1.95.0', 'rustc', '--bin', 'pending_prune', '--offline', '--locked', '--release', '--', '-Ccodegen-units=16', '-Clink-arg=-Wl,--emit-relocs']", 'linked .text f8197312788c5079a1ef8f560cbb8d23c8fbf3898f65fb498a6eb76036685122', 'linked .text f8197312788c5079a1ef8f560cbb8d23c8fbf3898f65fb498a6eb76036685122', "{'bytes': 1040, 'raw_equal_bytes': 996, 'relocation_bytes': 52, 'non_relocation_bytes': 988, 'equal_non_relocation_bytes': 988, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [227, 228, 229, 303, 304, 305, 392, 393, 394, 447, 448, 449, 684, 685, 686, 751, 752, 753, 843, 844, 845, 863, 864, 865, 930, 931, 932, 933, 972, 973, 974, 975, 992, 993, 994, 995, 1028, 1029, 1030, 1031, 1036, 1037, 1038, 1039], 'non_relocation_difference_offsets': []} rejected 2093", "iterator {'bytes': 592, 'raw_equal_bytes': 585, 'relocation_bytes': 8, 'non_relocation_bytes': 584, 'equal_non_relocation_bytes': 584, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [443, 444, 445, 446, 529, 530, 531], 'non_relocation_difference_offsets': []} rejected 1186", '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running unittests src/main.rs (work/low/build/debug/deps/pending_prune-bbb189b1e68affd4)', '', 'running 2 tests', 'test tests::inclusive_cutoff_empty_rows_and_duplicates ... ok', 'test tests::ordered_tree_and_two_phase_compaction ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests pending_prune', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'test_complete_comparison (test_l1shared_low_pending_prune_115.PendingPruneTests.test_complete_comparison) ... ok', 'test_destinations (test_l1shared_low_pending_prune_115.PendingPruneTests.test_destinations) ... ok', 'test_inlined_deadline (test_l1shared_low_pending_prune_115.PendingPruneTests.test_inlined_deadline) ... ok', 'test_tree_boundaries (test_l1shared_low_pending_prune_115.PendingPruneTests.test_tree_boundaries) ... ok', '', '----------------------------------------------------------------------', 'Ran 4 tests in 0.223s', '', 'OK']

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
    fdes = sweep.eh_frame_records(data, target.secs)[1]
    fde, = [r for r in fdes if r["start"] == START]
    inner, = [r for r in fdes if r["start"] == NEXT]
    require(inner["end"] == NEXT + 592, "iterator FDE")
    require(fde["end"] == END, "target FDE")
    for caller, endpoint in CALLS:
        call = target.read(caller, 5)
        require(call[0] == 0xe8 and dest(call, caller, 1) == endpoint, "caller")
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
    it = result["iterator"]
    it.update(fde=inner, mutations_rejected=mutations(it, *ITER_ARGS))
    print("iterator", it["byte_comparison"], "rejected", it["mutations_rejected"])
    it_body = bytes.fromhex(it["compiled_hex"])
    body = bytes.fromhex(result["compiled_hex"])
    result["text_sha256"] = digest(Elf(first).table(".text"))
    binary = HERE / "body.bin"
    path = HERE / "records.json"
    if args.write:
        (HERE / "iterator.bin").write_bytes(it_body)
        binary.write_bytes(body)
        path.write_text(json.dumps(result, indent=2) + "\n")
    else:
        require((HERE / "iterator.bin").read_bytes() == it_body, "iterator drift")
        require(binary.read_bytes() == body, "compiled body drift")
        require(json.loads(path.read_bytes()) == result, "record drift")


if __name__ == "__main__":
    main()
