# RE-010 #3925 | VaultRelationship next_element_seed and argument order

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 92966d3548 and the lane's RE-010-i3925-vaults-visitors comparator.
Scope is limited to two existing vaults comparisons in fp-vaults. Neither
the related byte-sequence visitor nor any shared generic is counted here.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Use separate target
directories with each pair built from the same source path. Both existing
workspaces carry pinned lockfiles, release opt-level 3, overflow checks,
ThinLTO and independently authored VaultRelationship derives. The first
uses tikv-jemallocator. The second has allocator externs and an ordinary
cargo build stopped at six missing _rjem_ symbols. Provide the vendored
jemalloc static archive at link time. No node or harness execution.

```sh
set -e
d=research/work-items/RE-010-i3925-vaults-seeds
a=research/work-items/RE-008-alt-oracle-hip3-template
b=research/work-items/RE-008-alt-spot-evm-outcome
for p in "$d" "$a" "$b"; do (cd "$p" && sha256sum -c MANIFEST.sha256); done
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for i in 1 2; do
    export CARGO_TARGET_DIR=$PWD/work/v11/b$i
    (cd "$a/harness" && cargo +1.95.0 build --release --locked --offline -j 4)
done
archive=$(find work/v11/b1/release/build -path '*/out/lib/libjemalloc_pic.a' -print -quit)
archive=$PWD/$archive
test -f "$archive"
for i in 1 2; do
    export CARGO_TARGET_DIR=$PWD/work/v12/seed$i
    (cd "$b/harness" && cargo +1.95.0 rustc -p alt_state_decode_bin --bin alt_state_decode_bin -j 4 --release --offline --locked -- -C "link-arg=$archive")
done
python3 "$d/check.py" work/v11/b1 work/v11/b2 work/v12/seed1 work/v12/seed2
```

The saved runs reused the first build pair and the jemalloc archive from
work/v12/b1 of RE-010-i3925-vaults-byte-seq (same vendored crate). Image
hashes in offline.log are path-specific. The replay checks local linked
image equality within each pair, both post-ThinLTO object bodies and
relocations against their own original censuses, and the regenerated
records and placed bytes. Initial generation used --write. Use --register
and `make catalogue` to replay the registry update.

## Observations

The two 353-byte ELF VA extents are 0x233e360..0x233e4c1 and
0x3b6de70..0x3b6dfd1 (exclusive ends). Each has one hit among equal-size
.text FDEs outside the nine 4-byte PC32, PLT32 and GOTPCREL fields.
The templates differ at offsets 137, 145, 215 and 223 in the argument
registers used at the two unit calls. The first sends the input byte in
dl to the 108-byte visit_u8 at 0x21d1d00. The second sends it in sil to
the 109-byte U8Deserializer method at 0x3b6a7e0. The latter consumes
40 0f b6 c6, whereas the former consumes 0f b6 c2. Signed and wider
conversions do not match. The two 125-byte Parent paths both take sil.

Prediction erases both target bodies and the two 398-byte callers at
0x2863d20 and 0x4445240. The adjacent sequence paths at 0x2863fa0 and
0x44453d0 supply enum and variant strings and call invalid_length. Its
formatter and error destinations select the correct region. Among
masked helper hits the vtable method must reference the unit format or
the Parent expectation respectively. This distinguishes unrelated hex
string visitors. A single RELATIVE-backed value.rs location within
16 KiB of the unit vtable names line 1096 column 17. Proximity is a
layout inference developed after inspection. One masked overflow helper
and its GOT entry resolve the final slot.

## Results and limitations

Matching bytes rise from 318 and 319 to 353 each, 706 of 706 total.
The script places each symbol as S + A - P, checks unmasked equality and
a unique raw hit, and compares CIEs and FDEs after recomputing start and
CIE displacements. Neither seed has LSDA. records.json retains object and
placed hashes, offsets, destination choices, frame bytes and helper edges.
The opposite template, shifted or shortened extent, flipped non-relocation
byte and perturbed destinations fail. No physical coverage or gate change.
Helper bodies, vtable contents, allocator identity and full vaults ownership
remain separate questions. Next trace additional users of the byte
deserializer to test how the two argument orders are selected.
