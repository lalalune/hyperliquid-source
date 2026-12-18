# RE-001 #3906 · Which map readers distinguish user settings and balances?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison based on eb65ed3d72 and [map-json](../RE-001-foundation-map-json/).
Both visitors are attributed by [owner evidence](../RE-001-node115-foundation-owner-evidence/functions.tsv)
to the foundation duplicate-key path. Only the two outer functions are counted.

## Observations

All addresses are ELF VAs, ends exclusive. Each E8 below is checked
against its caller FDE. Both visitors call 0x1db9350 and 0x285f6c0,
load the 13 bytes "duplicate key" at 0x5f7454 and call 0x2e322d0.

| Full FDE | Caller | Call site | Raw equal | Outside relocations | Fields | LSDA bytes |
|---|---|---|---|---|---|---|
| 0x278ec00..0x278f06a | 0x2d96820 | 0x2d96a55 | 1045/1130 | 1042/1042 | 22 | 80 |
| 0x278fb60..0x278fed1 | 0x2d65730 | 0x2d65965 | 805/881 | 801/801 | 20 | 72 |

The first loop advances by 48 at 0x278eef6. Its value call at
0x278ed6d reaches 0x1e39250. The sequence reader calls 0x2417d70
at 0x1e3937c. The string and object selectors 0x1e21fc0 and
0x1deba10 both call 0x23c6720. The seven slots at 0x642f400 match
the compiled length words, relocated pointers by contents and order
from Perp through AllBoleTokens. The equally sized visitor at 0x27ac6c0
calls 0x1e2f110 instead. Its tree scales by eight at 0x1e2f24c
where the first scales by sixteen at 0x1e393b4.

The second visitor calls 0x2d8bb30 at 0x278fcdd. Its 56-byte stride
also occurs in the vector cleanup at 0x2328144. The inner reader
calls the sequence and map arms at 0x2d8bc21 and 0x2d8bd65.
Both arms, 0x27d1e50 and 0x27caaf0, match the corresponding
compiled symbols outside relocations (376 and 620 bytes).
The outer bodies at 0x27a4270, 0x27a9270, 0x27aa8a0 and 0x27cdd00
have the same instruction layout but different value readers.
The [log](offline.log) records all same-layout FDEs and destinations.

## Interpretation and code generation

[stage.py](stage.py) specializes the existing Rust JSON harness for
User to BTreeSet of [AbstractionKind](../RE-008-alt-pair-contexts/harness/l/src/pairs.rs)
and User to L1Map of Token to Wei. Token and Wei are layout choices.
The child comparisons support the pair of word-sized entries.
They do not identify the field's business meaning.

With the default profile the set visitor has 882 bytes. Limiting
ThinLTO imports to 60 gives both visitors in one object and retains
the call to the tree iterator on the cleanup path. The nested visitor
also needs a second use of the inner tree iterator in this experiment.
Omitting walk::<Token, Wei> gave 954 bytes in both profiles.
The selected flags and contexts are experimental.

The matching set reader is in the default build. Its symbol is the
same as the 862-byte version referenced by the limited build.
Under default imports the 1,135-byte set reader, 938-byte enum reader,
two selectors and 319-byte name visitor all match outside fields.
Three jump tables and the two larger helpers' CFI and LSDA match.
The second table field of 0x2417d70 uses PC32 addend 28 for the
second table in the same section. [paths.py](paths.py) checks
the descriptors at 0x64237c0 and 0x6420058 and the ELF format
destinations 0x26a13f0 and 0x5c4f180. Those methods remain unproved.

## Independent check of the nested cleanup

The limited JSON build emits 308 bytes for the cleanup called at
0x278fd9d but branches to the small-map path in the opposite order.
[cleanup.rs](cleanup.rs) uses the repository's node115-base L1Map with
a 20-byte key and two u64 words per inner row. With four codegen units
there are 108 mismatches outside fields, starting at offset 103.
Five units give 289/308 bytes raw and 288/288 outside five fields at
0x23280f0. The row destructor named by its relocation at +0x11d
matches 0x22fdd80 with 164/171 raw and 163/163 outside two fields.
Both symbols name the same iterator at 0x24465c0. At import limit 60
the iterator has only 671 of the expected 938 bytes. Limit 65 retains
both cleanup matches and emits 938 bytes for the iterator, but 766
bytes outside the fields differ. The order of the initial branch
blocks differs. [cleanup.log](cleanup.log) retains both CFI
streams (trailing zero DW_CFA_nop padding ignored), the matching
28-byte vector LSDA and all seven fields. Neither helper is counted.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, GNU binutils and rustc 1.95.0 (LLVM 22.1.2).
Use fresh stage and output paths. Both passes rebuild the two
state packages with cached dependencies. No node, visor or probe is executed.

```sh
set -eu
d=research/work-items/RE-001-foundation-kind-json
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4
export RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0'
triple=x86_64-unknown-linux-gnu
deps=$triple/release/deps
out=work/kind-build
for i in c d; do
    h=work/kind-src-$i
    python3 -B "$d/stage.py" "$h"
    cargo +1.95.0 clean --offline --release --target "$triple" --target-dir "$out" \
        --manifest-path "$h/Cargo.toml" -p alt_state_decode_bin -p alt_state_decode
    cargo +1.95.0 build --offline --locked --release --target "$triple" \
        --manifest-path "$h/Cargo.toml" --target-dir "$out"
    mkdir -p "work/kind-$i/$deps" "work/limit-$i/$deps"
    cp "$out/$deps"/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o "work/kind-$i/$deps/"
    cargo +1.95.0 clean --offline --release --target "$triple" --target-dir "$out" \
        --manifest-path "$h/Cargo.toml" -p alt_state_decode_bin
    cargo +1.95.0 rustc --offline --locked --release --target "$triple" --target-dir "$out" \
        --manifest-path "$h/b/Cargo.toml" -- -Cllvm-args=-import-instr-limit=60
    cp "$out/$deps"/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o "work/limit-$i/$deps/"
done
python3 -B "$d/census.py" work/limit-c work/limit-d work/kind-c work/kind-d >work/kind.log
cmp work/kind.log "$d/offline.log"
bash "$d/cleanup.sh" "$out" work/cleanup-a
bash "$d/cleanup.sh" "$out" work/cleanup-b
python3 -B "$d/cleanup.py" work/cleanup-a work/cleanup-b >work/cleanup.log
cmp work/cleanup.log "$d/cleanup.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x278ec00 --stop-address=0x278f06a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x278fb60 --stop-address=0x278fed1 artifacts/node/115/hl-node
```

Append --write to census.py to regenerate bodies.bin and census.json.
Register with `python3 -B "$d/register.py"` and `make catalogue`.

## Controls and limits

Two relocation-qualified windows, zero raw-equal bodies. Of 2,011
bytes, 1,850 agree raw and all 1,843 outside 42 four-byte PC32,
PLT32 and GOTPCREL fields agree. Each addend is -4. The combined
checks reject all 16,088 one-bit changes, a redirected edge, a
one-byte shift and both one-byte extent changes. No twin credit.

The inner reader is 1,743 vs 1,735 bytes. The constructors at
0x2da1e80 and 0x2da5ae0 miss by one and three bytes, respectively.
The iterator 0x2443a40, error helper 0x1d75420 and read.rs line
597 vs 570 also differ in the selected profile. Link placement,
personality, deeper calls and whole-component identity remain open.
No gate change. Next check how the initial iterator
branch at 0x24465c0 depends on the callers of dying_next.
