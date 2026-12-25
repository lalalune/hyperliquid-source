# RE-002 · Alloy transaction field decoders and EIP-4844 fee calculation

The Linux x86-64 node #115 ELF at `artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All **15,856 linked bytes match** across eight complete FDEs. These
placements resolve the 249 raw mismatches remaining in the eight
registrations at `9ed3c2477c5cac984c64d0f20288d6138f60d42d`. Previous
candidates, including the earlier legacy decoder mismatch, remain archived.

| Native start | Compiler method | Input bytes equal | Linked bytes equal | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x14258d0 | EIP-4844 fake_exponential | 4,076 | 4,108 | 8 |
| 0x1427e80 | TxEip7702 rlp_decode_fields | 1,459 | 1,493 | 14 |
| 0x142a8b0 | TxEip4844 rlp_decode_fields | 1,533 | 1,569 | 15 |
| 0x14313f0 | TxLegacy rlp_decode_fields | 2,033 | 2,093 | 16 |
| 0x1431c20 | TxLegacy rlp_decode_with_signature | 1,041 | 1,078 | 10 |
| 0x1436430 | Signature decode_rlp_vrs | 846 | 860 | 5 |
| 0x14503b0 | TxKind decode | 543 | 547 | 1 |
| 0x430b930 | EIP-4844 fake_exponential | 4,076 | 4,108 | 8 |

## Compiler evidence

The [checker](check.py) extracts the EIP-7702 and EIP-4844 decoders
from the Rust 1.95.0 ThinLTO [withdrawals
probe](../RE-002-i3929-p01-alloy-withdrawals-root/README.md) and checks
its 1,078-byte legacy body against the earlier one. Four methods use
pinned [legacy ABI compiler records](../RE-002-legacy-bytes-abi/README.md).
Only the source bytes and compiler relocation attributes are used.
The two fee cases use the [data-equal compiler
packet](../RE-002-node115-data-equal-functions/README.md). That capture
preserves the complete alloy-eips 2.5.0 body, offsets, relocation types
and addends. The original relocation symbol names were not retained.
The checker uses unnamed offsets and records the inferred roles separately.
The 2.5.0 model agrees on the code. The location metadata in the node
is consistent with the 2.1.1 lead from the earlier survey. Neither
comparison uniquely identifies a release.

## Placement and controls

* Two candidate scans with zero and ff fills withhold every compiler
  relocation. The six decoder sections each have one candidate.
  The fee body has two. The [layout anchors](anchors.json) check exact
  ranges and hashes of Ruint, panic formatting, bytes helpers and the
  earlier [RLP decoders](../RE-002-node115-tokio-alloy-trie-decoders/README.md).
  Reference groups use the compiler type, transaction variant, decoder
  order and the positions of the two Vec fields within each method.
* Legacy panic locations use the unique adjacent legacy.rs 208:12 and
  211:22 descriptors, then the first following Ruint bytes.rs 257:13
  and 259:13 pair. The parity literal is unique. The fee helper uses
  the first and last matching EIP-4844 descriptors and division literals.
  Each pairs with the first following Ruint multiplication descriptor
  and split literal respectively. Both literal lengths agree with the
  tagged lengths in the input. The prior exact 9,327-byte Ruint
  div_rem_by_ref body and 44-byte panic_fmt provide distinct GOT slots.
* GNU as projects the [original inputs](input.bin) with all compiler
  fields intact. Rust-lld 22.1.2 places 13 PC32, 31 PLT32 and 33
  GOTPCREL fields. Both replays of these inputs produce identical
  [linked bytes](linked.bin), raw-symbol reports and projection ELFs.
  [links.json](links.json) preserves every comparison. Swapping 45
  destination choices, displacing each of 77 fields, shifting each
  range by one either way and flipping each byte all fail.

The choices use prior layout observations. No target text enters
the linker. Source identity, original graph, referenced data and
whole-ELF equivalence remain unresolved. No captured executable,
probe or projected image ran.

## Offline replay

From the repository root use Rust 1.95.0, GNU as, a Linux C toolchain,
Python with assertions, pyelftools, Capstone and a populated Cargo cache.
The two pinned compiler packets above have separate source reproduction
instructions. The [offline results](offline.log) use one withdrawals
object set, with the projection and comparisons repeated.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-transactions
h=research/work-items/RE-002-i3929-p01-alloy-withdrawals-root/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
d=$(mktemp -d "$PWD/work/trie-transactions.XXXXXXXX")
cp -a "$h" "$d/input"
CFLAGS=-g0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$d/target" \
    cargo +1.95.0 rustc -j2 --offline --release --locked \
    --manifest-path "$d/input/Cargo.toml" -p hl_i3929_alloy_bin \
    --bin hl_i3929_alloy_bin -- -C save-temps
python3 -B "$p/check.py" "$d/target/release/deps" "$d/first"
python3 -B "$p/check.py" "$d/target/release/deps" "$d/second"
cmp "$d/first/placed/normal" "$d/second/placed/normal"
```
