# RE-002 · BufMut methods in the Alloy probes

The Linux x86-64 node #115 ELF at `artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All **7,210 linked bytes match** in 70 complete FDEs. Eight previously
exact methods are controls and retain their owners. The remaining 62
FDEs total 6,090 bytes and gain 319 raw-equal bytes relative to their
previous registrations at `9ed3c2477c5cac984c64d0f20288d6138f60d42d`.
The [unmodified compiler bytes](input.bin) alone agree on 6,529 bytes,
including all 6,482 outside compiler fields.

| Compiler method | Slot | Length | Fields per FDE | Prior partial | Prior exact |
| --- | ---: | ---: | ---: | ---: | ---: |
| Vec BufMut::advance_mut | 32 | 82 | 5 | 14 | 0 |
| Vec BufMut::chunk_mut | 48 | 79 | 3 | 14 | 0 |
| Vec BufMut::put_slice | 56 | 106 | 2 | 10 | 4 |
| Vec BufMut::put_bytes | 64 | 174 | 2 | 10 | 4 |
| BufMut::put_i8, shared with slot 80 | 72 | 74 | 1 | 14 | 0 |

## Placement evidence

The [checker](check.py) reads a 376-byte compiler table and 45 reference
targets in the Rust 1.95.0 ThinLTO object from the [block-roots
probe](../RE-002-alloy-block-roots/harness). Its lockfile pins bytes
1.11.1. All 45 lengths reproduce the [import table
fingerprint](../RE-002-node115-tokio-alloy-trie-imports/check.py).
Searching dynamic references and FDE lengths selects 14 tables, including
the three used by the five larger transaction hash bodies. Each table
provides five distinct target starts. The compiler's put_i8 target is also
the target of slot 80, so these aliases contribute a single FDE per table.

The checker withholds every operand of those five methods. It obtains
reserve destinations from the independently exact slot 88 put_i16
siblings, verifies the six reserve targets and panic helper via their
[range and hash anchors](anchors.json), and resolves memcpy and memset
via the dynamic symbol table. It checks 42 descriptors derived from
the original bytes source paths and line/column values. Each table
precedes one contiguous triplet of buf_mut.rs descriptors at 1609:25,
1619:22 and 1635:64. These assignments precede the target text comparisons.
The candidate scan agrees with both zero and ff field fills. Five other
106-byte candidates outside these tables remain excluded. Their source
and type are unresolved.

GNU as preserves unmodified compiler sections and relocation fields.
Rust-lld 22.1.2 assigns the 42 PC32, 56 PLT32 and 84 GOTPCREL references
in the observed layout. [links.json](links.json) retains source and
output hashes, all starts, bindings, raw comparisons and negative results.
Changing the reserve or source group rejects 98 field substitutions.
Displacing each of 182 fields by eight, both one-byte range shifts at
each FDE and all 7,210 individual byte flips also fail. Two independent
compiler inputs produce identical raw symbol reports and projection ELFs.
No target instructions enter the link. The match remains conditional on
the observed layout and cannot establish the original Cargo graph,
unique source versions, all vtable contents or full ELF equivalence.

## Offline replay

Use the same Linux tools, Rust 1.95.0 and populated Cargo cache as the
block-roots packet. The [offline log](offline.log) records independent
compilations. No captured binary, generated probe or linked file is run.
The included license files preserve upstream terms.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-bufmut
h=research/work-items/RE-002-alloy-block-roots/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/trie-bufmut.XXXXXXXX")
for n in first second
do
    cp -a "$h" "$out/$n"
    CFLAGS=-g0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/$n-target" \
        cargo +1.95.0 rustc --manifest-path "$out/$n/Cargo.toml" \
        -j2 --locked --offline --release --bin hl_tr_probe -- \
        -C save-temps -Ccodegen-units=4
    python3 -B "$p/check.py" "$out/$n-target/release/deps" "$out/$n-link"
done
cmp "$out/first-link/placed/normal" "$out/second-link/placed/normal"
```

Only final LLVM numeric suffixes are removed from the JSON presentation
after the checks. The raw-symbol reports remain in each replay directory.
