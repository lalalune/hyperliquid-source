# RE-001 #3906 · Evicting the first row and resetting an L1Map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `979e2fa219541d989738686f494d3d5c00d0d557`. All addresses below are ELF VAs.
The shared [map](../../../src/node115-base/src/l1_map.rs) previously lacked
`pop_first` and `clear`. The [history](../RE-009-node115-abci-history-pop-first/README.md),
[set](../RE-001-node115-set-pop-2dd0350/README.md) and
[cache](../RE-012-node115-client-cache-map/README.md) probes had their own
versions. These five comparisons substitute the production implementation
and retain the earlier call destinations. All five were already registered.
No coverage credit or gate change.

## Evidence

Change types: non-ui

Proof of change: The shared Rust type now implements both operations.
The new [tests](../../../src/node115-base/tests/map_eviction.rs) failed
to compile against the base with nine missing-method errors. They now cover
a wrapped ring, empty and nonempty trees, repeated history eviction,
payload ownership and a destructor panic. A compact tree stays a tree at
32 remaining rows and returns to a ring at 31. An empty tree also resets
on an unsuccessful pop. Changing only the post-pop threshold to 33
breaks the history and boundary tests.

Test results: [Offline output](offline.log) records 13 focused Cargo tests,
five standalone tests at each of optimization levels 0 and 3, a successful
Linux release cross-build, two object builds and the retained replay.

Runtime logs: [Comparison and tests](offline.log) and
[full source bytes, exception bytes and relocation records](records.json).
Only reconstructed Rust tests ran locally on arm64 macOS. No captured
code, Linux test executable, network client or native allocator probe ran.

## Observations and interpretation

At [0x4de3d10](../RE-001-node115-l1map-pop-first-k32/README.md)
the tree path calls 0x51d9930 at 0x4de3d41, loads the length at +24
and tests unsigned less than 32 at 0x4de3d55 before considering the
return value. At 0x4de3dbe the other branch reads the ring length.
Zero produces EAX = 0. Otherwise 0x4de3dd6 compares head + 1 with
capacity and wraps at the end. The loads at 0x4de3df6 and 0x4de3df9
use the old head at stride 16. NonZeroU32 and u64 are a layout witness.

The caller at 0x2754f54 pops rows via 0x2dd0350 when the length exceeds
its limit. The two history layouts are reached from 0x420b900,
0x420b9c0 and 0x2754c70. At 0x4dc0950, called by the cache update
at 0x5a5d5a0, both the normal exit at 0x4dc0a41 and the cleanup at
0x4dc0aa2 install the words (0, 8, 0, 0). This supports replacing
the container with an unallocated ring. The panic test uses a synthetic
drop and checks the observable replacement. It does not reproduce the
original payload destructor.

## Implementation and comparison

| Method | VA | Bytes | Raw equal | Equal outside fields | LSDA VA |
|---|---|---:|---:|---:|---|
| pop_first, history | 0x2dd0070 | 724 | 701 | 700/700 | 0x28275c |
| pop_first, set | 0x2dd0350 | 760 | 736 | 736/736 | 0x282784 |
| pop_first, history | 0x3ceb040 | 686 | 663 | 662/662 | 0x300758 |
| pop_first, history | 0x3ceb5a0 | 724 | 702 | 700/700 | 0x3007a8 |
| clear, cache | 0x4dc0950 | 368 | 340 | 336/336 | 0x37832c |

Two builds agree on the bodies, all fields and all five 40-byte LSDAs.
One local symbol's LLVM promotion suffix differed between output directories.
Only the text following `.llvm.` in symbol names is omitted for comparison.
Five of five bodies agree outside the 32 four-byte PLT32 or GOTPCREL
operands with addend -4. None agrees raw. The [replay](check.py)
checks the FDE PC, extent, shared CIE and LSDA pointer, then places
the fields with the reference packets' callees and slots. This reproduces
3,262/3,262 bytes. Before placement 3,142 match raw and 3,134/3,134
match outside fields. Each in-place low-bit flip of a code byte and
each redirected target field fails validation, 3,294 controls total.

The cache build retains two further uncredited pop attempts in the objects
table. The nonzero-key instance has 360 versus 525 bytes at 0x4de3d10.
The Arc-pair instance has 734 versus 529 at 0x4de4340.
No padding, truncation or aligned comparison was used for either.

## Reproduce

Run from the repository root with the patch and new files applied.
The [build](build.sh) compiles the shared map unchanged, the history
driver from RE-009, and [cache.rs](cache.rs). It uses rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.14 and pyelftools 0.33.
The Linux target needs the rustc standard library. The locked net-utils
build supplies the vendored libc for the two Rust allocator interfaces.
The allocator sources are tikv-jemallocator 0.6.0 and tikv-jemalloc-sys
0.6.1 from the cache probe's existing patch paths. No native C link is
required for the ELF relocatable objects. The LLVM threshold of 305
in the cache driver comes from the set probe and is a comparison setting.

```sh
set -eu
p=research/work-items/RE-001-i3906-pair23-A-map-eviction
w=$(mktemp -d "$PWD/work/eviction.XXXXXX")
export CARGO_BUILD_JOBS=1
export CARGO_TARGET_DIR="$w/base"
cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml \
  --test map_eviction --test map_removal --test map_search --test map_wide_remove_stays_large
cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu \
  --manifest-path src/node115-base/Cargo.toml
CARGO_TARGET_DIR="$w/linux" CARGO_PROFILE_RELEASE_PANIC=unwind \
  CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo +1.95.0 build --release --locked --offline \
  --target x86_64-unknown-linux-gnu --manifest-path src/net-utils/Cargo.toml --features async-tcp
for i in a b; do bash "$p/build.sh" "$w/$i" "$w/linux"; done
python3 -B "$p/check.py" "$w/a" "$w/b"
python3 -B "$p/check.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

For the original compile failure use the reference revision of l1_map.rs
in place of the first copy below. For the threshold control change only
the argument inside pop_first from `Self::ENTRY_LIMIT / 2` to
`Self::ENTRY_LIMIT / 2 + 1`.

```sh
cp src/node115-base/src/l1_map.rs "$w/l1_map.rs"
echo 'pub mod l1_map;' > "$w/lib.rs"
for level in 0 3; do
  rustc +1.95.0 --edition=2024 --crate-name node115_base --crate-type rlib \
    -Copt-level="$level" -Coverflow-checks=yes --out-dir "$w" "$w/lib.rs"
  rustc +1.95.0 --edition=2024 --test --extern "node115_base=$w/libnode115_base.rlib" \
    -Copt-level="$level" -Coverflow-checks=yes src/node115-base/tests/map_eviction.rs -o "$w/test"
  "$w/test" --test-threads=1
done
```

## Limitations

The comparison binds reference destinations, without independently
rebuilding helper bodies, GOT contents, the allocator or final ELF.
Full CFI and callback identity remain open. The concrete value types are
inferred. The implementation reuses the map's row-width policy. The
observations here establish the compact-row case only. Next compare a
wide-value pop specialization to check whether it ever demotes.
