# RE-002. Rust Result cleanup for collection layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The 27 complete Rust core windows already covered 4,163 bytes.
Direct agreement increases from 3,500 to 3,572 bytes. All 3,527 bytes
outside the original 159 fields agree. No window matches literally.
The original IDs, boundary, attribution and rejected evidence remain
available. The 19 distinct [compiler bodies](bodies.bin) occupy 2,996
bytes. Repeated bodies use shared offsets.

| Prior packet | Count |
| --- | ---: |
| [Same extent census](../RE-002-i3929-harness-same-extent-census/) | 14 |
| [Wave 2](../RE-002-i3929-harness-same-extent-wave2/) | 1 |
| [Wave 3](../RE-002-i3929-harness-same-extent-wave3/) | 12 |

## Independent compile

The [probe](probe.rs) instantiates Rust's own
`Result<T, rmp_serde::decode::Error>` cleanup. T ranges over collections,
public crate types, tuples, two-variant enums and records. These are
layout examples. The original application types remain unknown.
The matching profiles combine rmp-serde 1.3.0, bytes 1.11.1,
Serde 1.0.217 and tikv-jemallocator 0.6.0 from thinlto_sv1 with
IndexMap 2.7.1 from w5_alloc_collections. These are explicitly separate
locked builds. No reconstructed node dependency graph is assumed.

[Replay](rebuild.py) compiles 24 profiles before opening the target.
The [trials](trials.tsv) retain 648 profile and window combinations.
Of 5,829 same-length pairs, 1,308 qualify including layout aliases.
Replay selects four codegen units and retains the decoder error
trait object or, for `0x187be30`, the I/O error vector. Every qualifying
alias in a selected profile must supply identical bytes. Where a
known BTreeMap helper supplies the payload route, replay selects a
BTreeMap representative. Elsewhere, it uses a shortest matching symbol.

## IndexMap and hashbrown

The three 262-byte and seven 264-byte wrappers all reach the hashbrown
source locations `0x647a820` and `0x647a910`. The file suffix is
`hashbrown-0.15.2/src/raw/mod.rs`. At those references, both compiler
and target specify line 2489 column 9 and line 169 column 43 respectively.
Their absolute path prefixes and file lengths differ. The same ten
functions use the overflow panic GOT entry and the unwind import.
The compiler-generated 2.7.1 profile supplied 60 qualifying instances
across the ten sites. Neither the 2.5.0 nor the 2.14.2 control supplied
a same-length candidate there. These controls support the tested
layout. The precise upstream IndexMap version remains open.

## Other references and limits

The [records](records.json) check 189 switch arms, 57 allocator
references and 27 I/O helper routes. The I/O bodies at `0x189e140`
and `0x3025e80` qualify against 206 and 209 bytes respectively from
other units. The local 170-byte and 173-byte alternatives fail length
checks. Both helper variants are retained. The exact original call
graph remains open.

Eight payload tail jumps occur in the 71-byte and 78-byte bodies.
Two use `0x302b780`, where the complete 445-byte Content destructor
qualifies. Four reach already registered BTreeMap layout helpers at
`0x392d9f0`, `0x392ea10`, `0x392f8e0` and `0x392ffe0`. The specific
tree probe misses all four helper lengths. At `0x189f8b0` and
`0x30277e0`, the payload type remains unresolved and the representative
destructor fails length comparison. No helper gains new credit.

Each corrected byte was outside the old field masks. The replay
retains all 72 failures, checks field offsets, widths, kinds and
addends, and never rewrites compiler bytes. Negative checks cover
4,163 compiler bytes, 756 switch-table bytes and one redirection per
recorded field. The result is static relocation-qualified evidence.
No component, first-party, literal or whole-program gate follows.

## Offline replay

Use Linux x86-64, rustc 1.95.0 and pyelftools 0.33. Repeat in fresh
directories. [Offline output](offline.log) compares two independent
pairs of dependency roots. Compiler manifests may differ if the
toolchain or cached crate source paths differ. The probes and node
remain unexecuted.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-rmp-collections
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/rmp-collections.XXXXXXXX")
for name in thinlto_sv1 thinlto_sv2 w5_alloc_collections
do
    target="$build/base"
    if [ "$name" = w5_alloc_collections ]
    then
        target="$build/collections"
    fi
    CARGO_TARGET_DIR="$target" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --manifest-path "$h/$name/Cargo.toml" --release --locked --offline \
        --target x86_64-unknown-linux-gnu
done
python3 -B "$p/rebuild.py" "$build/base" "$build/collections"
```
