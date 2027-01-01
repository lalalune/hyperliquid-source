"""RE-001 #3906. Replay unlinked L1Map eviction objects against five #115 FDEs."""
import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
from struct import pack, unpack

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PANIC, RELEASE, RESUME = 0x64df4c0, 0x64df4a0, 0x63f0a50
# ELF VAs checked against the prior history, set, and cache packets. No
# address comes from a read of the new object's matching target operand.
SITES = {
    0x2dd0070: (0x11a6080, 724, [0x26e0d30, 0x2373100, 0x247c020, 0x2dff370, RESUME, PANIC]),
    0x2dd0350: (0x11a60d4, 760, [0x26e1000, 0x2358e80, 0x2483b90, 0x246e3a0, RESUME, PANIC]),
    0x3ceb040: (0x124fbd8, 686, [0x37121e0, 0x3dc3660, 0x3935e80, 0x392ea10, RESUME, PANIC]),
    0x3ceb5a0: (0x124fc80, 724, [0x3712950, 0x3db01e0, 0x3932c30, 0x3d10dd0, RESUME, PANIC]),
    0x4dc0950: (0x12f8488, 368, [0x5250480, 0x57d76b0, 0x57d76b0, RELEASE,
                                  0x57d76b0, RELEASE, PANIC, RESUME]),
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 · Evicting the first row and resetting an L1Map', '', 'Foundation, Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference `979e2fa219541d989738686f494d3d5c00d0d557`. All addresses below are ELF VAs.', 'The shared [map](../../../src/node115-base/src/l1_map.rs) previously lacked', '`pop_first` and `clear`. The [history](../RE-009-node115-abci-history-pop-first/README.md),', '[set](../RE-001-node115-set-pop-2dd0350/README.md) and', '[cache](../RE-012-node115-client-cache-map/README.md) probes had their own', 'versions. These five comparisons substitute the production implementation', 'and retain the earlier call destinations. All five were already registered.', 'No coverage credit or gate change.', '', '## Evidence', '', 'Change types: non-ui', '', 'Proof of change: The shared Rust type now implements both operations.', 'The new [tests](../../../src/node115-base/tests/map_eviction.rs) failed', 'to compile against the base with nine missing-method errors. They now cover', 'a wrapped ring, empty and nonempty trees, repeated history eviction,', 'payload ownership and a destructor panic. A compact tree stays a tree at', '32 remaining rows and returns to a ring at 31. An empty tree also resets', 'on an unsuccessful pop. Changing only the post-pop threshold to 33', 'breaks the history and boundary tests.', '', 'Test results: [Offline output](offline.log) records 13 focused Cargo tests,', 'five standalone tests at each of optimization levels 0 and 3, a successful', 'Linux release cross-build, two object builds and the retained replay.', '', 'Runtime logs: [Comparison and tests](offline.log) and', '[full source bytes, exception bytes and relocation records](records.json).', 'Only reconstructed Rust tests ran locally on arm64 macOS. No captured', 'code, Linux test executable, network client or native allocator probe ran.', '', '## Observations and interpretation', '', 'At [0x4de3d10](../RE-001-node115-l1map-pop-first-k32/README.md)', 'the tree path calls 0x51d9930 at 0x4de3d41, loads the length at +24', 'and tests unsigned less than 32 at 0x4de3d55 before considering the', 'return value. At 0x4de3dbe the other branch reads the ring length.', 'Zero produces EAX = 0. Otherwise 0x4de3dd6 compares head + 1 with', 'capacity and wraps at the end. The loads at 0x4de3df6 and 0x4de3df9', 'use the old head at stride 16. NonZeroU32 and u64 are a layout witness.', '', 'The caller at 0x2754f54 pops rows via 0x2dd0350 when the length exceeds', 'its limit. The two history layouts are reached from 0x420b900,', '0x420b9c0 and 0x2754c70. At 0x4dc0950, called by the cache update', 'at 0x5a5d5a0, both the normal exit at 0x4dc0a41 and the cleanup at', '0x4dc0aa2 install the words (0, 8, 0, 0). This supports replacing', 'the container with an unallocated ring. The panic test uses a synthetic', 'drop and checks the observable replacement. It does not reproduce the', 'original payload destructor.', '', '## Implementation and comparison', '', '| Method | VA | Bytes | Raw equal | Equal outside fields | LSDA VA |', '|---|---|---:|---:|---:|---|', '| pop_first, history | 0x2dd0070 | 724 | 701 | 700/700 | 0x28275c |', '| pop_first, set | 0x2dd0350 | 760 | 736 | 736/736 | 0x282784 |', '| pop_first, history | 0x3ceb040 | 686 | 663 | 662/662 | 0x300758 |', '| pop_first, history | 0x3ceb5a0 | 724 | 702 | 700/700 | 0x3007a8 |', '| clear, cache | 0x4dc0950 | 368 | 340 | 336/336 | 0x37832c |', '', 'Two builds agree on the bodies, all fields and all five 40-byte LSDAs.', "One local symbol's LLVM promotion suffix differed between output directories.", 'Only the text following `.llvm.` in symbol names is omitted for comparison.', 'Five of five bodies agree outside the 32 four-byte PLT32 or GOTPCREL', 'operands with addend -4. None agrees raw. The [replay](check.py)', 'checks the FDE PC, extent, shared CIE and LSDA pointer, then places', "the fields with the reference packets' callees and slots. This reproduces", '3,262/3,262 bytes. Before placement 3,142 match raw and 3,134/3,134', 'match outside fields. Each in-place low-bit flip of a code byte and', 'each redirected target field fails validation, 3,294 controls total.', '', 'The cache build retains two further uncredited pop attempts in the objects', 'table. The nonzero-key instance has 360 versus 525 bytes at 0x4de3d10.', 'The Arc-pair instance has 734 versus 529 at 0x4de4340.', 'No padding, truncation or aligned comparison was used for either.', '', '## Reproduce', '', 'Run from the repository root with the patch and new files applied.', 'The [build](build.sh) compiles the shared map unchanged, the history', 'driver from RE-009, and [cache.rs](cache.rs). It uses rustc 1.95.0', '(59807616e, LLVM 22.1.2), Python 3.12.14 and pyelftools 0.33.', 'The Linux target needs the rustc standard library. The locked net-utils', 'build supplies the vendored libc for the two Rust allocator interfaces.', 'The allocator sources are tikv-jemallocator 0.6.0 and tikv-jemalloc-sys', "0.6.1 from the cache probe's existing patch paths. No native C link is", 'required for the ELF relocatable objects. The LLVM threshold of 305', 'in the cache driver comes from the set probe and is a comparison setting.', '', '```sh', 'set -eu', 'p=research/work-items/RE-001-i3906-pair23-A-map-eviction', 'w=$(mktemp -d "$PWD/work/eviction.XXXXXX")', 'export CARGO_BUILD_JOBS=1', 'export CARGO_TARGET_DIR="$w/base"', 'cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml \\', '  --test map_eviction --test map_removal --test map_search --test map_wide_remove_stays_large', 'cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu \\', '  --manifest-path src/node115-base/Cargo.toml', 'CARGO_TARGET_DIR="$w/linux" CARGO_PROFILE_RELEASE_PANIC=unwind \\', '  CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \\', '  CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo +1.95.0 build --release --locked --offline \\', '  --target x86_64-unknown-linux-gnu --manifest-path src/net-utils/Cargo.toml --features async-tcp', 'for i in a b; do bash "$p/build.sh" "$w/$i" "$w/linux"; done', 'python3 -B "$p/check.py" "$w/a" "$w/b"', 'python3 -B "$p/check.py"', '(cd "$p" && shasum -a 256 -c MANIFEST.sha256)', '```', '', 'For the original compile failure use the reference revision of l1_map.rs', 'in place of the first copy below. For the threshold control change only', 'the argument inside pop_first from `Self::ENTRY_LIMIT / 2` to', '`Self::ENTRY_LIMIT / 2 + 1`.', '', '```sh', 'cp src/node115-base/src/l1_map.rs "$w/l1_map.rs"', 'echo \'pub mod l1_map;\' > "$w/lib.rs"', 'for level in 0 3; do', '  rustc +1.95.0 --edition=2024 --crate-name node115_base --crate-type rlib \\', '    -Copt-level="$level" -Coverflow-checks=yes --out-dir "$w" "$w/lib.rs"', '  rustc +1.95.0 --edition=2024 --test --extern "node115_base=$w/libnode115_base.rlib" \\', '    -Copt-level="$level" -Coverflow-checks=yes src/node115-base/tests/map_eviction.rs -o "$w/test"', '  "$w/test" --test-threads=1', 'done', '```', '', '## Limitations', '', 'The comparison binds reference destinations, without independently', 'rebuilding helper bodies, GOT contents, the allocator or final ELF.', 'Full CFI and callback identity remain open. The concrete value types are', "inferred. The implementation reuses the map's row-width policy. The", 'observations here establish the compact-row case only. Next compare a', 'wide-value pop specialization to check whether it ever demotes.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['15c86202b8bbdb624cd5a1c2fabf8edf783b9f09496f72c352e62cc89404aa92  README.md', '8d4abb12a2864fb3287d6cc8d4ce7f9641139d35e3cbaf26d1393f63dc025cf5  build.sh', '2949ae912ebdb7e655af4816954d74db551e7fac11df237d6570ab2faf4dc434  cache.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'b0486671484113f6f5e8f4bf2c4b047ae34c5421f7dceab997145255f87407a9  offline.log', '2a437e3cb1d7c7d33bf36b6149054c49ecf3c4b36a97356c934f7d226ba0ea5c  records.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def check(condition, label):
    if not condition:
        raise ValueError(label)


def digest(data):
    return sha256(data).hexdigest()


def extract(build):
    objects = {}
    for group in ("history", "cache"):
        for path in sorted((build / group).glob("probe.probe.*.o")):
            with path.open("rb") as f:
                elf = ELFFile(f)
                check(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object")
                symbols = elf.get_section_by_name(".symtab")
                for sym in symbols.iter_symbols():
                    name = sym.name
                    if not (sym["st_size"] and "L1Map$LT$" in name and
                            ("9pop_first17h" in name or "5clear17h" in name)):
                        continue
                    section = elf.get_section(sym["st_shndx"])
                    code = section.data()
                    check(section.name == ".text." + name and sym["st_info"]["type"] == "STT_FUNC"
                          and sym["st_value"] == 0 and sym["st_size"] == len(code), "source extent")
                    lsda = elf.get_section_by_name(".gcc_except_table." + name)
                    refs = []
                    for field in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                        symbol = symbols.get_symbol(field["r_info_sym"]).name
                        symbol = symbol.split(".llvm.")[0]
                        refs.append([field["r_offset"], field["r_info_type"], field["r_addend"], symbol])
                    key = str(len(code))
                    check(key not in objects, "ambiguous specialization")
                    objects[key] = dict(name=name, group=group, code=code.hex(), sha256=digest(code),
                                        relocations=refs, lsda=lsda.data().hex())
    return objects


def placed(code, fields, start, destinations):
    out = bytearray(code)
    after = 0
    for (off, kind, addend, name), dest in zip(fields, destinations, strict=True):
        check(addend == -4 and after < off <= len(code) - 4 and code[off:off + 4] == bytes(4),
              "field range or addend")
        if dest in (PANIC, RELEASE):
            check(kind == 9 and code[off-2:off] == b"\xff\x15" and
                  ("panic_in_cleanup" if dest == PANIC else "_rjem_sdallocx") in name, "GOT call")
        else:
            check(kind == 4 and code[off - 1] == 0xe8 and
                  (name == "_Unwind_Resume" if dest == RESUME else bool(name)), "direct call")
        out[off:off + 4] = pack("<i", dest + addend - (start + off))
        after = off + 4
    return bytes(out)


def verify(target, objects):
    elf = ELFFile(target)
    check(elf["e_machine"] == "EM_X86_64", "target architecture")

    def read(va, n):
        offset, = elf.address_offsets(va, n)
        target.seek(offset)
        data = target.read(n)
        check(len(data) == n, "truncated read")
        return data

    records = []
    for start, (fde, n, destinations) in SITES.items():
        header = read(fde, 21)
        size, delta, pc, extent, aug, lsda_delta = unpack("<IIiiBi", header)
        check(fde + 4 - delta == 0x103d604 and fde + 8 + pc == start and
              extent == n and aug == 4 and size >= 17, "FDE linkage")
        lsda_va = fde + 17 + lsda_delta
        obj = objects[str(n)]
        code = bytes.fromhex(obj["code"])
        lsda = bytes.fromhex(obj["lsda"])
        check(len(code) == n and digest(code) == obj["sha256"], "body hash")
        check(len(lsda) == 40 and read(lsda_va, 40) == lsda, "LSDA drift")
        refs = obj["relocations"]
        native = read(start, n)
        check(placed(code, refs, start, destinations) == native, "body or destination drift")
        # A mutated branch or data operand cannot hide behind a mask.
        for i in range(n):
            bad = bytearray(code)
            bad[i] ^= 1
            try:
                differs = placed(bad, refs, start, destinations) != native
            except ValueError:
                differs = True
            check(differs, "accepted body corruption")
        for off, _, _, _ in refs:
            wrong_target = bytearray(native)
            wrong_target[off] ^= 1
            check(placed(code, refs, start, destinations) != wrong_target, "accepted wrong target")
        raw = sum(x == y for x, y in zip(native, code, strict=True))
        compared = n - 4 * len(refs)
        record = dict(start=hex(start), end=hex(start + n), fde=hex(fde), lsda=hex(lsda_va),
                      native_sha256=digest(native), source_sha256=obj["sha256"],
                      call_targets_or_slots=[hex(t) for t in destinations],
                      bytes=n, raw_equal=raw, equal_outside_fields=compared,
                      mutations_rejected=n + len(refs))
        records.append(record)
        print(hex(start), "bytes", n, "raw", raw, "outside fields", compared,
              "LSDA", hex(lsda_va), len(lsda), "mutations", n + len(refs))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--source", type=Path, default=Path("src/node115-base/src/l1_map.rs"))
    args = parser.parse_args()
    path = HERE / "records.json"
    if args.builds:
        check(len(args.builds) == 2, "two builds required")
        left, right = args.builds
        objects = extract(left)
        check(objects == extract(right), "object drift")
        check(all((b / "l1_map.rs").read_bytes() == args.source.read_bytes() for b in args.builds),
              "source drift")
    else:
        check(not args.write, "no regeneration without builds")
        objects = json.loads(path.read_text())["objects"]
    with open("artifacts/node/115/hl-node", "rb") as target:
        check(file_digest(target, "sha256").hexdigest() == SHA, "target drift")
        target.seek(0)
        print("RE-001 #3906", SHA)
        records = verify(target, objects)
    data = dict(target_sha256=SHA, source_sha256=digest(args.source.read_bytes()),
                objects=objects, comparisons=records)
    if args.write:
        path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    check(json.loads(path.read_text()) == data, "packet drift")
    print("verified", len(records), "FDEs", len(args.builds), "builds")


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
