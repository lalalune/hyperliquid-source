# RE-002 · Alloy RLP decoders and the withdrawals root

Linux x86-64 node #115 at `artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The observed ELF layout gives **27,973 / 27,973 raw-equal bytes** across
29 complete FDEs. This gains 818 bytes over the same registrations at
`aa2ef4c257346ef9112a6171701358e239ae8992`. Three previously had partial
placements. The [input sections](input.bin) agree on 27,111 bytes,
including all 27,101 outside the 218 compiler fields. [linked.bin](linked.bin)
is the full rust-lld output for those sections.

| Compiler method or specialization | FDE starts | Bytes each |
| --- | --- | ---: |
| Bytes RLP decoder | 0x14290c0, 0x142bbe0, 0x142df30, 0x14304b0 | 563 |
| u64 RLP decoder | 0x1429380, 0x142bea0, 0x142e1f0, 0x1430770, 0x1432d50 | 529 |
| u128 RLP decoder | 0x14295a0, 0x142c0c0, 0x142e410 | 544 |
| Ruint decoder | 0x14297c0, 0x142c2e0, 0x142e630 | 714 |
| Ruint decoder | 0x14367d0, 0x143c180 | 681 |
| Vec decoder using SignedAuthorization | 0x1429a90 | 904 |
| Vec decoder with access-list cleanup | 0x1429e20 | 2,700 |
| Vec decoder for fixed-width items | 0x142c5b0 | 1,019 |
| Vec decoder calling the preceding specialization | 0x142c9b0 | 1,795 |
| Vec decoder with access-list cleanup | 0x142e900, 0x1430990 | 2,649 |
| TxLegacy::tx_hash_with_type | 0x14326a0 | 531 |
| TxLegacy::encode_for_signing | 0x1432bd0 | 348 |
| Withdrawals ordered_trie_root_with_encoder | 0x1439bc0 | 2,712 |
| SignedAuthorization::decode | 0x143c5e0 | 2,457 |
| RawVec::grow_one | 0x143af10, 0x14502d0 | 88 |

## Source and layout evidence

* The [withdrawals harness](../RE-002-i3929-p01-alloy-withdrawals-root/README.md)
  provides all 29 sections. Its root body reproduces the earlier pinned
  bytes. The [RLP probe](../RE-002-i3929-alloy-rlp-vendor-census/harness)
  independently reproduces the remaining 28 bodies and their compiler
  field offsets, widths, kinds and addends, including the four prior
  [Vec comparisons](../RE-002-i3929-harness-same-extent-census/README.md).
  Both builds use alloy-consensus 2.1.1, alloy-rlp 0.3.16 and alloy-primitives
  1.6.1. The unmodified harness libraries report unused Result warnings.
* The RLP probe's alloy-eip2930 0.2.4 line 19 column 54 and alloy-eip7702
  0.6.4 line 225 column 24 have no matching descriptors. The withdrawals
  build with 0.2.3 and 0.6.3 emits the compatible line 15 column 54 and
  line 212 column 24 respectively. These are distinct compiler outputs for
  data references. No target instruction bytes enter the link.
* The checker scans complete equal-sized FDEs with all fields withheld as
  00 and ff. Three Ruint decoders select the first pair of bytes.rs
  panic records after the corresponding access-list record. Two further
  681-byte Ruint decoders between the last u64 decoder and SignedAuthorization
  select the last two pairs before the authorization record. The other two
  candidate bodies of that size are outside this group and receive no credit.
* The access-list records occur in transaction order. Cleanup uses the
  nearest of four [pinned helper locations](anchors.json). The two
  grow_one instances have identical compiler sections. Their adjacent
  finish_grow functions scale by 48 and 32 bytes, which distinguishes
  the outer and inner vector paths. Byte vtables use the independently
  located five-slot tables from the earlier proof packet. The 376-byte
  legacy table uses two dynamic references and a full comparison of the
  unrelocated data. The withdrawals root uses adjacent root.rs locations
  and the earlier anchored helper group.
* [links.json](links.json) retains original raw differences and control
  comparisons. Relinking with the other growth helper or alternative
  data and cleanup placements rejects 30 substitutions. All 218 displaced
  fields, 58 shifted starts and 27,973 single-byte flips fail.

The result is conditional on prior layout observations. Record selection
among multiple similar locations is an inference. Identical embedded
methods do not establish original crate versions. Existing differences
in reservation and legacy length helpers remain separate, as do data,
callee and full ELF equivalence.

## Offline replay

Use Rust 1.95.0, GNU as, a Linux x86-64 C toolchain, Python with assertions,
pyelftools, Capstone and a populated Cargo cache for both harnesses. The
[checker](check.py) imports the pinned block-roots experiment. See the
[offline log](offline.log) for the original builds and controls.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-decoders
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/trie-decoders.XXXXXXXX")
for item in wd al
do
    if test "$item" = wd
    then
        h=research/work-items/RE-002-i3929-p01-alloy-withdrawals-root/harness
    else
        h=research/work-items/RE-002-i3929-alloy-rlp-vendor-census/harness
    fi
    d="$out/$item"
    mkdir -p "$d/objects"
    cp -a "$h" "$d/input"
    CFLAGS=-g0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$d/target" \
        cargo +1.95.0 rustc -j2 --offline --release --locked \
        --manifest-path "$d/input/Cargo.toml" -p hl_i3929_alloy_bin \
        --bin hl_i3929_alloy_bin -- -C save-temps
    cp "$d/target"/release/deps/hl_i3929_alloy_bin-*.o "$d/objects/"
done
python3 -B "$p/check.py" "$out" "$out/link"
```

The replay retains raw-symbols.json. Only terminal numeric LLVM suffixes
are removed for presentation after comparison. No captured binary,
probe or projected executable was run. Alloy crates retain their published
terms. Included license files preserve those terms.
