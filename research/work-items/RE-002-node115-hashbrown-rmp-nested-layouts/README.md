# RE-002. Nested MessagePack Result drops

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Three existing Rust core FDEs for `Result<T, rmp_serde::decode::Error>`
improve from 806 to 814 literal byte positions out of 896. The
[complete, unlinked compiler bodies](bodies.bin) agree everywhere
outside 22 original four-byte relocations, or 808 of 808 bytes.
Six bytes inside those fields agree by coincidence. No new literal
window, helper credit or gate follows.

| Native start | Archive record | Bytes | Old direct | New direct |
| --- | --- | ---: | ---: | ---: |
| `0x14a7fe0` | [Wave 3](../RE-002-i3929-harness-same-extent-wave3/) #3 | 314 | 298 | 300 |
| `0x187f580` | [Wave 2](../RE-002-i3929-harness-same-extent-wave2/) #111 | 257 | 224 | 228 |
| `0x300dbb0` | [First wave](../RE-002-i3929-harness-same-extent-census/) #1386 | 325 | 284 | 286 |

## What the compiler distinguishes

[The probe](probe.rs) retains function pointers for actual Rust
destructors using the pinned Wave 20 A and collections dependencies.
[Trials](trials.tsv) record eligible symbols across nine builds.
[The report](records.json) includes the three archived failures, the
full comparisons and the referenced compiler symbols. Type choices
model observed layouts. The node's exact payload types and original
crate versions remain open.

* For `0x14a7fe0` nested String and Vec of bytes payloads give the
  same body. Both choices remain visible.
* At `0x187f580` fifteen 257-byte symbols pass the wrapper comparison
  in the chosen profile. Checking both edges into `0x2310540`
  (239 bytes) leaves one, a vector of cells containing a vector of
  alloy-primitives 1.7.3 Log values and two u64s. Its cleanup calls
  `0x2309a30` (57 bytes). Both callees agree outside their own fields.
  The 14 alternatives include six length misses and eight same-length
  failures. This is a bounded discrimination among compiled choices.
* At `0x300dbb0` IndexMap 2.7.1 with a three-u64 key and String
  value also gives the 120-byte bucket-vector helper at `0x3002850`.
  The two location records at `0x647a820` and `0x647a910` share
  `hashbrown-0.15.2/src/raw/mod.rs` and coordinates 2489/9 and
  169/43 with the probe. The complete build paths have different hashes.

All three switch tables agree on all seven arms under their own
PC-relative semantics. The I/O destinations `0x14a88b0`, `0x189e140`
and `0x3025e80` qualify against 206-, 206- and 209-byte variants
of the same destructor elsewhere in the chosen builds. Local 170-,
170- and 173-byte copies fail the extent check. The unlinked probe
therefore does not reproduce the original complete link graph.
The verifier also checks jemalloc GOT, cleanup and overflow panic
slots and the unwind import. It mutates all 896 source bytes,
all 84 table bytes, and redirects all 22 fields individually.
No observed displacement enters any compiler body.

## Offline replay

Use Linux x86-64, rustc 1.95.0 and pyelftools 0.33. Repeat in fresh
directories. [Offline output](offline.log) compares two independent
pairs of dependency roots. Compiler manifests may differ if the
toolchain or cached crate source paths differ. The probes and node
remain unexecuted.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-rmp-nested-layouts
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/rmp-nested-layouts.XXXXXXXX")
for name in thinlto_sv1 w5_alloc_collections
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
