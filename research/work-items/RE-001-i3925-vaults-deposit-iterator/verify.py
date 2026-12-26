#!/usr/bin/env python3
"""RE-001 #3925. Rebuild both iterator projections and the held-out B-tree helper."""
import argparse
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Run without -O")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = str(HERE.relative_to(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as registry
from byte_progress import compare

V = runpy.run_path(str(HERE.parent / "RE-001-i3925-vaults-vault-rmp-serialize/verify.py"))
read = V["va_bytes"]
sha = V["sha"]
SPOT, DROP, NEXT = 0x3C6D040, 0x44E46E0, 0x3905690
SD, UNWRAP = 0x64DF4A0, 0x64DF830
LOC = (0x646EBC0, 0x646EC38)
# Fixed sizes and bindings, ordered by compiler relocation offset.
PLAN = {
    SPOT: ("deposit_iter4spot", 180, []),
    DROP: ("drop_in_place$LT$deposit_iter..Amounts$GT$", 90, [SD, NEXT]),
    NEXT: ("10dying_next", 938, [SD] * 4 + [LOC[0], UNWRAP, LOC[1], UNWRAP]),
}
CALLS = {
    0x44AD030: (2468, {0x44AD759: SPOT}),
    0x44AD9E0: (2367, {0x44ADF28: NEXT, 0x44AE116: NEXT, 0x44AE30A: DROP}),
    DROP: (90, {0x44E4726: NEXT}),
}


def location(obj, name):
    """Follow the object Location.file relocation into the actual source path."""
    elf = ELFFile(io.BytesIO(obj))
    data = elf.get_section_by_name(name).data()
    assert len(data) == 24 and data[:8] == bytes(8)
    rel = elf.get_section_by_name(".rela" + name)
    r, = rel.iter_relocations()
    assert r["r_offset"] == 0 and r["r_info_type"] == 1
    sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
    strings = elf.get_section(sym["st_shndx"])
    assert strings.name.startswith(".rodata")
    offset = sym["st_value"] + r["r_addend"]
    n, line, column = struct.unpack_from("<QII", data, 8)
    path = strings.data()[offset:offset+n]
    assert len(path) == n and path.endswith(b"/btree/navigate.rs")
    return [path.decode(), line, column]


def extract(target):
    result = {}
    for path in target.glob("x86_64-unknown-linux-gnu/release/deps/deposit_iter-*.deposit_iter.*.rcgu.o"):
        obj = path.read_bytes()
        for symbol, body, rels in V["object_relocated_functions"](obj):
            for start, (needle, size, bindings) in PLAN.items():
                if needle not in symbol:
                    continue
                assert start not in result and len(body) == size and len(rels) == len(bindings)
                for r, dest in zip(rels, bindings):
                    off = r["offset"]
                    assert body[off:off+4] == bytes(4) and r["addend"] == -4
                    if dest in LOC:
                        assert r["kind"] == 2
                        r["location"] = location(obj, r["symbol"])
                    elif dest == NEXT:
                        assert r["kind"] == 4
                    else:
                        assert r["kind"] == 9
                        if dest == SD:
                            assert r["symbol"] == "_rjem_sdallocx"
                        else:
                            assert dest == UNWRAP and r["symbol"].endswith("6option13unwrap_failed")
                result[start] = symbol, body, rels
    assert result.keys() == PLAN.keys()
    assert result[DROP][2][1]["symbol"] == result[NEXT][0]
    return result


def build():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/cargo", CARGO_TARGET_DIR=tmp,
                   RUSTFLAGS="-C save-temps")
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
               "--target", "x86_64-unknown-linux-gnu", "--manifest-path", "harness/Cargo.toml"]
        print("fresh target and Cargo home:", *cmd, flush=True)
        run = subprocess.run(cmd, cwd=HERE, env=env, capture_output=True, text=True)
        if run.returncode:
            print(run.stderr, file=sys.stderr)
            run.check_returncode()
        return extract(Path(tmp))


def target_checks(data, built):
    fdes = {}
    for row in V["fde_extents"](data)[1]:
        a = row["start"]
        if a in PLAN or a in CALLS:
            assert a not in fdes and row["section"] == ".text"
            fdes[a] = row["end"] - a
    for start, (_, size, _) in PLAN.items():
        assert fdes[start] == size
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, (size, calls) in CALLS.items():
        assert fdes[start] == size
        insns = list(decoder.disasm_lite(read(data, start, size), start))
        assert insns[-1][0] + insns[-1][1] == start + size
        edges = {pc: int(arg, 16) for pc, n, op, arg in insns
                 if op == "call" and n == 5 and int(arg, 16) in PLAN}
        assert edges == calls
        print(hex(start), "pinned calls", [(hex(k), hex(v)) for k, v in edges.items()])

    elf = ELFFile(io.BytesIO(data))
    got = elf.get_section_by_name(".got")
    for slot in (SD, UNWRAP):
        off = slot - got["sh_addr"]
        assert off % 8 == 0 and 0 <= off <= got["sh_size"] - 8
    dyn = elf.get_section_by_name(".rela.dyn").data()
    pointers = {}
    for slot, info, addend in struct.iter_unpack("<QQq", dyn):
        if slot in (SD, UNWRAP, *LOC):
            assert info == 8 and slot not in pointers
            pointers[slot] = addend
    assert pointers == {SD: 0x635DE30, UNWRAP: 0x1680C10, LOC[0]: 0x43A956, LOC[1]: 0x43A956}
    for r, slot in zip(built[NEXT][2], PLAN[NEXT][2]):
        if slot in LOC:
            n, line, col = struct.unpack("<QII", read(data, slot + 8, 16))
            assert r["location"] == [read(data, pointers[slot], n).decode(), line, col]
    print("R_X86_64_RELATIVE", {hex(k): hex(v) for k, v in pointers.items()})


def destinations(start, target, rels):
    return [start + r["offset"] + 4 + struct.unpack_from("<i", target, r["offset"])[0]
            for r in rels]


def packet(data, built):
    target_checks(data, built)
    records, blob = [], b""
    for start, (_, size, expected) in PLAN.items():
        symbol, body, rels = built[start]
        target = read(data, start, size)
        comparison = compare(body, target, rels)
        assert comparison["relocation_qualified"]
        assert destinations(start, target, rels) == expected
        # Perturb every byte. Even changes hidden by legitimate RELA masks must fail.
        rejected = 0
        for i in range(size):
            corrupt = bytearray(target)
            corrupt[i] ^= 1
            if (not compare(body, corrupt, rels)["relocation_qualified"]
                    or destinations(start, corrupt, rels) != expected):
                rejected += 1
        assert rejected == size
        print(hex(start), size, "bytes, raw equal", comparison["raw_equal_bytes"],
              "destinations", list(map(hex, expected)), "mutations rejected", rejected)
        records.append(dict(start=start, end=start+size, symbol=symbol, source_offset=len(blob),
                            source_body_sha256=sha(body), target_body_sha256=sha(target),
                            relocations=rels, destinations=list(map(hex, expected)),
                            comparison=comparison, rejected_mutations=rejected,
                            held_out=start == NEXT))
        blob += body
    return blob, dict(packet=REL, target_sha256=sha(data), records=records)


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 -vV', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', '$ python3 -B tools/vaults_registry_i3925.py --overlaps (before registration)', 'node115 window overlaps: 0', '$ python3 -B research/work-items/RE-001-i3925-vaults-deposit-iterator/verify.py', 'research/work-items/RE-001-i3925-vaults-deposit-iterator a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'fresh target and Cargo home: cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path harness/Cargo.toml', 'fresh target and Cargo home: cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path harness/Cargo.toml', "0x44ad030 pinned calls [('0x44ad759', '0x3c6d040')]", "0x44ad9e0 pinned calls [('0x44adf28', '0x3905690'), ('0x44ae116', '0x3905690'), ('0x44ae30a', '0x44e46e0')]", "0x44e46e0 pinned calls [('0x44e4726', '0x3905690')]", "R_X86_64_RELATIVE {'0x646ebc0': '0x43a956', '0x646ec38': '0x43a956', '0x64df4a0': '0x635de30', '0x64df830': '0x1680c10'}", '0x3c6d040 180 bytes, raw equal 180 destinations [] mutations rejected 180', "0x44e46e0 90 bytes, raw equal 82 destinations ['0x64df4a0', '0x3905690'] mutations rejected 90", "0x3905690 938 bytes, raw equal 906 destinations ['0x64df4a0', '0x64df4a0', '0x64df4a0', '0x64df4a0', '0x646ebc0', '0x64df830', '0x646ec38', '0x64df830'] mutations rejected 938", 'Two clean builds agree with packet', 'Registry has one exact window per new extent', '$ cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3925-vaults-deposit-iterator/harness/Cargo.toml (test output)', 'running 4 tests', 'test l1_map::tests::lazy_insert_reads_the_input_only_on_a_miss ... ok', 'test tests::caller_layout_and_zero_balance_scan ... ok', 'test tests::partially_consumed_amounts ... ok', 'test l1_map::tests::small_and_large_entry_operations_match ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '$ cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml (summaries)', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.08s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.11s', 'test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s', 'test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '$ python3 -B tools/vaults_registry_i3925.py --overlaps (after registration)', 'node115 window overlaps: 0', '$ make catalogue-check', 'python3 tools/catalogue.py --check', 'Catalogue and progress tables match pinned inputs.']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = V["load_target"]()
    print(REL, sha(data), "capstone", capstone.__version__)
    built = build()
    assert built == build(), "clean builds differ"
    blob, doc = packet(data, built)
    for name, payload in [("records.json", (json.dumps(doc, indent=2)+"\n").encode()),
                          ("bodies.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(payload)
        assert path.read_bytes() == payload, name
    print("Two clean builds agree with packet")
    if not args.write:
        windows = registry.load()["windows"]
        for rec in doc["records"][:2]:
            w, = [w for w in windows if w["target"] == "node115"
                  and w["start"] < rec["end"] and rec["start"] < w["end"]]
            assert (w["start"], w["end"]) == (rec["start"], rec["end"])
            assert w["source"]["body_sha256"] == rec["source_body_sha256"]
            assert w["component"] == "foundation"
            assert w.get("dependency") == ("rust-core" if rec["start"] == DROP else None)
        print("Registry has one exact window per new extent")


if __name__ == "__main__":
    main()
