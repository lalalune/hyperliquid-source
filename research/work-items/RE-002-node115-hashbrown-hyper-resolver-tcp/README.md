# RE-002 #3929. Connect future cleanup and its TCP child in one Hyper build

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation dependencies rust-core and vendored-crates.

The [connector probe](../RE-002-node115-hashbrown-hyper-resolver/)
qualified three 257-byte parents. Its TCP children were 491 or 498
bytes. The [near census](../RE-002-i3929-p01-hyper-fork-near/)
qualified the 533-byte TCP child in a separate build. Can one source
and one compiler object give both methods, with the call between them?

## Observation

Apply the late URL profile and the same remote field order to Hyper
0.14.16. Rebuild using the [P01 lock](../RE-002-i3929-p01-hyper-fork-client/harness/),
including Tokio 1.53.1 and h2 0.3.26. Two probes retain the same
parent and child sections together in one object per probe. In each,
the parent's PLT32 at +111 names that child's local section. The
following ELF virtual addresses and direct counts come from complete
.text FDEs.

| Parent | Direct | TCP child | Direct | Seven-entry table |
| --- | ---: | --- | ---: | --- |
| 0x15a9c50 | 217/257 | 0x15a8900 | 460/533 | 0x4686dc |
| 0x174d9c0 | 217/257 | 0x174ccc0 | 461/533 | 0x480510 |
| 0x2aa31b0 | 217/257 | 0x2a938c0 | 455/533 | 0x6033b8 |

Both probes give 2,027/2,370 directly and 1,938/1,938 outside
108 unplaced fields. The compiler body digests are identical to the
two earlier candidates. [Full comparisons](records.json) include every
raw difference offset and source reference. No registry bytes change.

For each TCP child, a PC32 at +27 references the switch table.
The seven compiler relocations name the child section itself.
Subtracting each table entry's byte position from its addend gives
the relative labels +81, +388, +388, +311, +40, +40 and +154.
All 21 native offsets from the three table bases give these labels.
The verifier rejects a bit flip at every one of the 84 table bytes,
all 1,938 literal flips and 108 field omissions.

The 108 references divide into 75 calls or jumps with a qualifying
callee from this build, 18 references to the allocator slot, six
unwind references, three tables and six Timer calls with the wrong
callee extent. The Arc cleanup bodies at 0x5ce8da0 and 0x5ce86d0
qualify for 801 and 389 bytes respectively outside their own fields.
The `_rjem_sdallocx` slot points to 0x635de30. This is a slot check.
The allocator body itself is outside this comparison.

## Remaining difference

Each TCP child calls the same local `Option<tokio::runtime::Timer>`
cleanup at +216 and +436. The referenced #115 functions are 136
bytes at 0x15acd10, 0x174edb0 and 0x2abc7e0. This build emits 210
bytes. Changing only Tokio's codegen-unit count can produce the
136-byte form while losing the Arc forms. The
[control builds](controls.json) retain both top-level compiler bodies
and give these helper lengths for the connector probe.

| Tokio codegen units | First Arc | Second Arc | Timer |
| --- | ---: | ---: | ---: |
| Target lengths | 801 | 389 | 136 |
| Release default | 801 | 389 | 210 |
| 1 | 927 | 384 | 136 |
| 8 | 927 | 389 | 210 |
| 12 | 821 | 389 | 210 |

The single-unit Timer compares at 112 of 136 bytes directly and all
112 bytes outside six fields at 0x15acd10. It remains a separate
control. No tested profile simultaneously reproduces both Arc forms
and the Timer. The original codegen configuration remains open. These
checks compare known compiler forms without recovering final placement
or claiming that the selected Cargo graph was used by the node.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, pyelftools 0.33, GNU patch,
native development dependencies for the P01 harness and a populated
Cargo cache. The crate archives, earlier patch files, probe sources
and lock are pinned in [rebuild.py](rebuild.py). The P01 probe uses
12 codegen units. The connector probe uses 16. Both use release
optimization, overflow checks, saved objects and ThinLTO. Neither a
captured binary nor any output probe executable runs.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-hyper-resolver-tcp
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
dir=$(mktemp -d "$PWD/work/connect-tcp.XXXXXXXX")
archive=$(find "${CARGO_HOME:-$HOME/.cargo}/registry/cache" -name hyper-0.14.16.crate -print -quit)
python3 -B "$p/rebuild.py" "$dir/default" --prepare "$(dirname "$archive")"
h="$dir/default/harness/Cargo.toml"
export RUSTFLAGS='-C save-temps'
CARGO_TARGET_DIR="$dir/default/target" cargo +1.95.0 build --release --offline --locked --manifest-path "$h"
for n in 1 8 12
do
    CARGO_TARGET_DIR="$dir/tokio$n" cargo +1.95.0 build --lib --release --offline --locked \
        --manifest-path "$h" --config "profile.release.package.tokio.codegen-units=$n"
done
python3 -B "$p/rebuild.py" "$dir/default" --controls "$dir/tokio1" "$dir/tokio8" "$dir/tokio12"
```

The [offline log](offline.log) records the two probe comparisons and
the three controls. Omit the variant loop and the final `--controls`
arguments for only the two main comparisons.
