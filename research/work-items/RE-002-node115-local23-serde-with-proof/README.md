# RE-002 #3929 · Authorization address serializer in node #115

Vendored-crates, local23-serde-with. Linux x86-64 PIE
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `f5117dd4f7fa083c6ca9362004dd9943f68da354`. The shared checkout
advanced to `88a671d84d3e582265b3e927cf21a454937fe55e` during analysis.
The three cited vendor trees and target had no diff from base at that revision.

## Question and result

The [pretty writer study](../RE-002-i11389-p18-evm-auth-pretty/README.md)
left the identity of the address call at ELF VA `0x44f2c99` open.
Can the vendored serde_with adapter explain that field? The scalar path
passes a prefixed 42-byte address string to its output helper. This excludes
direct application of serde_with 3.25.0's stock Hex to the 20 address bytes.
The evidence establishes a field ABI and formatting behavior. The original
Rust symbol remains unknown.

## Static observations

* The loop at `0x46672e0` scales the count by 128, passes R14 in RDI to
  `0x44f2b90` at `0x466747f`, then advances R14 by 128 on success.
* Two distinct FDEs at `0x44f2b90` and `0x5b647e0` load the six keys
  chainId, address, nonce, yParity, r, s in order. The seven-byte address
  literals reside at `0x7d35bd` and `0x93e2b3`. Both writers save the record
  pointer in RBX. After the second key succeeds, each passes record +0x68
  in RDI and R14 in RSI. The E8 calls at `0x44f2c99` and `0x5b648e6`
  resolve to `0x3d40320` and `0x4e2dcf0` respectively.
* Both callees put 0x7830 at stack +14 (little-endian ASCII 0x).
  The scalar blocks read bytes 0 through 19, index `0123456789abcdef`
  at `0x455d40` with high and low nibbles, and fill stack +16 through +55.
  This places the last input byte at record +0x7b. The normal capacity
  path surrounds a call taking RSI = stack +14 and EDX = 42 with quote
  stores. The sinks differ, at `0x46708b0` and `0x50a3510`.
* The script reads the five .eh_frame records directly using their shared
  zR CIE and signed PC-relative starts. It hashes both complete 814-byte
  callee spans independently. 790 bytes agree raw. All 786 bytes outside
  the seven four-byte displacements agree. Offsets +0x2a, +0x50, +0x282
  reference RIP-relative data or slots. +0x29f, +0x2cc, +0x306, +0x324
  are direct call operands. This is a target-to-target comparison.
  No catalogue difference list or rebuilt object is used.

## Source interpretation and limits

Under `src/node115-db/vendor/`, `serde_with-3.25.0/src/ser/mod.rs`
forwards As to SerializeAs. The Hex implementations in `src/hex.rs`
pass encode or encode_upper directly to serialize_str. Both examples
show two digits per byte without a prefix. The human-readable branch
in `alloy-primitives-1.7.3/src/bits/serde.rs` uses Buffer<N, true>,
consistent with the observed format for N = 20. A custom writer could
also produce it.

The actual serde_with consumer in `alloy-eip7702-0.6.4/src/auth_list.rs`
gates its SerializeAs adapter on serde and serde-bincode-compat. That
derived representation has inner, yParity, r, s with a nested Authorization.
The six flat keys exclude that direct derived shape under ordinary pretty
JSON serialization. SignedAuthorizationWire and pretty JSON are inferred
from the earlier study and the keys. Neither adapter exclusion determines
whether serde_with occurs elsewhere. Vendoring 3.25.0 establishes no
enabled feature, successful build or target version. The candidate versions
3.16.1, 3.21.0 and 3.24.0 remain unverified.

The CPU-dispatched alternative, indirect slots, reserve paths and sink
internals remain unchecked. A next step is to compare the two alternate
encoders reached via +0x29f against the scalar digit order. No target
execution, compiler reconstruction, whole-ELF equivalence or gate change.

## Offline replay

Python 3.12.14 with Capstone 5.0.7, x86-64 Intel syntax and detail enabled.
The log records input hashes, raw call bytes and three rejected in-memory
mutations to the prefix, final digit destination and output length.
Each control reruns the scalar checks independently of the target hash.

```sh
p=research/work-items/RE-002-node115-local23-serde-with-proof
python3 -B research/work-items/RE-002-node115-local23-serde-with-proof/verify.py >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
