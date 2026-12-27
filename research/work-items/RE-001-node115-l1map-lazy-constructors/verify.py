"""Rebuild two lazy map insertion shapes and check the callers and operands in node #115."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

Build = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-call-bindings/verify.py"))["Build"]
# Constructor address or GOT slot, tree insertion, queue insertion, literal, Location.
ROOTS = {
    0x24226c0: (0x2c65980, 0x26dd760, 0x24bfa00, 0x5ee15f, 0x642faf0),
    0x2422930: (0x64e4e90, 0x26da400, 0x24bfb10, 0x5ee15f, 0x642faf0),
    0x4da4790: (0x55e4ad0, 0x51f4880, 0x57eb220, 0x9171a2, 0x649cc08),
    0x4da5330: (0x64e4e90, 0x51f11c0, 0x57ef0c0, 0x9171a2, 0x649cc08),
}
# Containing FDE, lookup, offset of first call, offset of lazy call.
CALLERS = {
    0x24226c0: [(0x2c7fd80, 0x2db67b0, 659, 675)],
    0x4da4790: [(0x514d080, 0x4dcdbd0, 693, 709)],
    0x2422930: [(0x2d33e50, 0x2db7040, a, b) for a, b in [(948, 991), (2004, 2052)]],
    0x4da5330: [(p, 0x4dc3590, a, b) for p in [0x5a1a490, 0x5a1b0a0]
                for a, b in [(948, 991), (2004, 2052)]],
}
DECODE = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MESSAGE = b"Out of bounds access"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(image, addr, length):
    off = image.offset(addr)
    return bytes(image.blob[off:off + length])


def body(image, addr):
    start, end = image.exact_fde(addr)
    return read(image, start, end - start)


def endpoint(image, addr):
    code = body(image, addr)
    return dict(start=addr, size=len(code), sha256=sha(code))


def destination(data, start, pos):
    return start + pos + 4 + struct.unpack_from("<i", data, pos)[0]


def callers(image, start):
    result = []
    for parent, entry, first, last in CALLERS[start]:
        raw = body(image, parent)
        stream = {a-parent: (op, args) for a, _, op, args in DECODE.disasm_lite(raw, parent)}
        for pos, target in [(first, entry), (last, start)]:
            require(stream[pos] == ("call", hex(target)) and raw[pos] == 0xe8, "call boundary")
            require(destination(raw, parent, pos + 1) == target, "relative call target")
        direct = last in (675, 709)
        lo, hi = (first - 59, last + 11) if direct else (first, last + 8)
        block = [[p, *ins] for p, ins in stream.items() if lo <= p < hi]
        require([op for _, op, _ in block].count("call") == 2, "intervening call")
        require(block[-1][1:] == ["mov", ("rbp" if direct else "rax") + ", qword ptr [rax]"],
                "returned value read")
        require(lo in stream and hi in stream, "partial instruction")
        result.append(dict(caller=endpoint(image, parent), lookup=endpoint(image, entry),
                           calls=[first, last], instructions=block))
    return result


def operands(image, build, name, start, raw, mandatory):
    direct = len(raw) == 279
    kinds = [4 if direct else 9, 4, 4, 2, 2, 9]
    labels = ["5roots6lookup" if direct else "8provider7resolve", "12insert_entry",
              "10insert_mut", ".rodata", ".data.rel.ro", "6option13expect_failed"]
    result = []
    for rel, kind, label, expected in zip(build.operands(".text." + name), kinds, labels,
                                          mandatory, strict=True):
        pos, actual, addend, (symbol, sec, val) = rel
        require(actual == kind and addend == -4 and label in symbol, "compiler reference")
        addr = destination(raw, start, pos)
        require(addr == expected, f"unexpected binding at {start:#x}+{pos}")
        row = dict(offset=pos, destination=addr, symbol=label)
        if kind in (4, 9):
            target = addr if kind == 4 else image.relative()[addr]
            if kind == 9:
                require(target == (0x1680bd0 if "expect_failed" in label else 0x3c11570), "GOT")
            row["callee"] = endpoint(image, target)
            if kind == 4:
                row["local_size"] = len(build.functions[sec.removeprefix(".text.")][0])
        elif label == ".rodata":
            require(build.data[sec][val:val+20] == read(image, addr, 20) == MESSAGE, "message")
            row["literal"] = MESSAGE.decode()
        else:
            path, line, col = image.location(addr, image.relative())
            require((path, line, col) == ("base/src/l1_map/entry.rs", 64, 17), "target Location")
            n, l, c = struct.unpack_from("<QII", build.data[sec], val + 8)
            ref, = [r for r in build.operands(sec) if r[0] == val]
            _, typ, extra, (_, path_sec, offset) = ref
            source = build.data[path_sec][offset+extra:offset+extra+n].decode()
            require(typ == 1 and source.endswith("src/l1_map.rs"), "source Location")
            row.update(location=[path, line, col], local_location=["src/l1_map.rs", l, c])
        result.append(row)
    return result


EXPECTED_OFFLINE_LOG_EXACT = ['Base 69242c0efaec8b3dd5ffbca0bcb3619130bb0107', 'Linux x86-64, offline source builds, static ELF reads', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'bash research/work-items/RE-001-node115-l1map-lazy-constructors/build.sh <out>', '    Finished `release` profile [optimized] target(s) in 23.56s', 'Pass 1', '0x24226c0 279 bytes, 259 equal, 6 operands, 279 single-byte controls rejected', '0x2422930 263 bytes, 242 equal, 6 operands, 263 single-byte controls rejected', '0x4da4790 279 bytes, 259 equal, 6 operands, 279 single-byte controls rejected', '0x4da5330 263 bytes, 241 equal, 6 operands, 263 single-byte controls rejected', '7b7e2a3cdf2bfef93597264952155347d430785fee52005eea6e659cdf399194 rebuilt.bin', '44afc88d15949ec415c5ae7f798766dc78ec421ce863073207d2998d8545eec3 comparison.json', 'Clean rebuild', '0x24226c0 279 bytes, 259 equal, 6 operands, 279 single-byte controls rejected', '0x2422930 263 bytes, 242 equal, 6 operands, 263 single-byte controls rejected', '0x4da4790 279 bytes, 259 equal, 6 operands, 279 single-byte controls rejected', '0x4da5330 263 bytes, 241 equal, 6 operands, 263 single-byte controls rejected', '7b7e2a3cdf2bfef93597264952155347d430785fee52005eea6e659cdf399194 rebuilt.bin', '44afc88d15949ec415c5ae7f798766dc78ec421ce863073207d2998d8545eec3 comparison.json', 'Without inline(always) on the two value methods', '0000000000000000 0000000000000279 t node115_base::l1_map::Entry<K,V>::or_insert_with', '0000000000000000 0000000000000266 t node115_base::l1_map::Entry<K,V>::or_insert_with', 'ValueError: method mismatch', 'cargo +1.95.0 test --release -j2 --offline --locked --manifest-path src/node115-base/Cargo.toml', '     Running tests/map_lazy_values.rs', '', 'running 3 tests', 'test failed_construction_after_lookup_does_not_publish_a_row ... ok', 'test hit_skips_constructor_and_miss_returns_the_inserted_slot ... ok', 'test wrapped_hits_and_bad_occupied_indexes_never_invoke_the_constructor ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '157 passed, 0 failed, 0 ignored', '', 'Integration 1fa8693c2492c6f20cccc8f3aba22e38e610b48c', '   Compiling zmij v1.0.23', '   Compiling node115-checkpoint-clock-text v0.1.0', '    Finished `release` profile [optimized] target(s) in 26.30s', 'First locked build on this base', 'error: cannot update the lock file src/node115-base/Cargo.lock because --locked was passed to prevent this', 'cargo +1.95.0 metadata --format-version 1 --offline --manifest-path src/node115-base/Cargo.toml', 'First report replay on the new lock after the body digest passed', 'ValueError: replay drift in comparison.json', '+      "symbol": "_ZN12node115_base6l1_map18Entry$LT$K$C$V$GT$14or_insert_with17h3ff213a5ba7084f7E",', '+      "symbol": "_ZN12node115_base6l1_map18Entry$LT$K$C$V$GT$14or_insert_with17h779db31a026b4972E",', '-      "symbol": "_ZN12node115_base6l1_map18Entry$LT$K$C$V$GT$14or_insert_with17h84986765d81ffa59E",', '-      "symbol": "_ZN12node115_base6l1_map18Entry$LT$K$C$V$GT$14or_insert_with17ha568d9f3a3d94c55E",', 'Report with disambiguators excluded', '0x24226c0 279 bytes, 259 equal, 6 operands, 279 single-byte controls rejected', '0x2422930 263 bytes, 242 equal, 6 operands, 263 single-byte controls rejected', '0x4da4790 279 bytes, 259 equal, 6 operands, 279 single-byte controls rejected', '0x4da5330 263 bytes, 241 equal, 6 operands, 263 single-byte controls rejected', '7b7e2a3cdf2bfef93597264952155347d430785fee52005eea6e659cdf399194 rebuilt.bin', '6bd6e43dadb379eac8d19947734bc9289743e064edad8295784c824d1728a585 comparison.json', '0x24226c0 279 bytes, 259 equal, 6 operands, 279 single-byte controls rejected', '0x2422930 263 bytes, 242 equal, 6 operands, 263 single-byte controls rejected', '0x4da4790 279 bytes, 259 equal, 6 operands, 279 single-byte controls rejected', '0x4da5330 263 bytes, 241 equal, 6 operands, 263 single-byte controls rejected', '7b7e2a3cdf2bfef93597264952155347d430785fee52005eea6e659cdf399194 rebuilt.bin', '6bd6e43dadb379eac8d19947734bc9289743e064edad8295784c824d1728a585 comparison.json', 'Clean repeat on latest lock', '0x24226c0 279 bytes, 259 equal, 6 operands, 279 single-byte controls rejected', '0x2422930 263 bytes, 242 equal, 6 operands, 263 single-byte controls rejected', '0x4da4790 279 bytes, 259 equal, 6 operands, 279 single-byte controls rejected', '0x4da5330 263 bytes, 241 equal, 6 operands, 263 single-byte controls rejected', '7b7e2a3cdf2bfef93597264952155347d430785fee52005eea6e659cdf399194 rebuilt.bin', '6bd6e43dadb379eac8d19947734bc9289743e064edad8295784c824d1728a585 comparison.json', 'cargo +1.95.0 test --release -j2 --offline --locked --manifest-path src/node115-base/Cargo.toml', '157 passed, 0 failed, 0 ignored']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def verify(obj):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    image = load_image()
    build = Build(obj.read_bytes())
    records, output = [], bytearray()
    for start, destinations in ROOTS.items():
        raw = body(image, start)
        name, = [s for s in build.entries[len(raw)] if "or_insert_with" in s]
        local, rels = build.functions[name]
        check = compare(local, raw, rels)
        require(check["relocation_qualified"] and check["relocation_bytes"] == 24, "method mismatch")
        expected = (*destinations, 0x64df770)
        edges = operands(image, build, name, start, raw, expected)
        fields = {r["offset"] + i for r in rels for i in range(4)}
        rejected = 0
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            if i not in fields:
                require(not compare(local, bad, rels)["relocation_qualified"], "changed instruction")
            else:
                require(compare(local, bad, rels)["relocation_qualified"], "masked control")
                try:
                    operands(image, build, name, start, bad, expected)
                except ValueError as err:
                    if "unexpected binding" not in str(err):
                        raise
                else:
                    raise ValueError("accepted redirected operand")
            rejected += 1
        print(f"{start:#x} {len(raw)} bytes, {check['raw_equal_bytes']} equal, "
              f"{len(rels)} operands, {rejected} single-byte controls rejected")
        records.append(dict(id=f"node115-fp-foundation-lazy-{start:x}", start=start, end=start+len(raw),
                            target_body_sha256=sha(raw), source_body_sha256=sha(local),
                            source_offset=len(output), symbol_prefix=name.rsplit("17h", 1)[0], relocations=rels, comparison=check,
                            bindings=edges, callers=callers(image, start)))
        output.extend(local)
    return dict(target_sha256=SHA256, capstone=capstone.__version__, records=records), output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("object", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, code = verify(args.object)
    for path, data in [(HERE / "rebuilt.bin", code),
                       (HERE / "comparison.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, f"replay drift in {path.name}")
        print(sha(data), path.name)
