# RE-002 #3929 — Legacy chainId and nonce writer bindings

Vendored-crates, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `60f37a3dbb139b1a97a439870818732b3143ad35`. The shared checkout
advanced during inspection to `1dbab69412afe60990cb5a32dd7c653175d39a3b`.
The retained build and cited vendor trees had no diff against the base.

## Evidence

The [codec census](../RE-002-node115-deps-wave-alloy-serde/) left the
destinations masked. The [Legacy](../RE-011-i3918-evm-tx-write-2331bf0/),
[Reth payload](../RE-011-evm-reth-payload-44ec9f0/) and
[FallibleWriter](../RE-011-evm-eip2930-5b5faa0/) studies provide caller
leads, including the last optional call. The new check resolves the
PLT32 field at decimal offset 34 in each optional writer by requiring
agreement with an independent direct call in its consumer. All addresses
are ELF virtual addresses. The log records the E8 bytes and field keys.

| Legacy entry | chainId helper | Some and nonce destination | Binary call destination | Length register |
|---|---|---|---|---|
| 0x2331bf0 | 0x2967a00 | 0x29fe9c0 | 0x25e8220 | edx |
| 0x44ec9f0 | 0x3d3ee70 | 0x43c4270 | 0x4199e30 | ecx |
| 0x5b5ea70 | 0x4efffd0 | 0x4fb2d10 | 0x57cf4b0 | edx |

Each caller saves input RSI in R14 and serializer RDX in R15. The
compare and subtract-with-borrow compute six fields for zero and seven
for one. Zero at input +0 bypasses the chainId key and value together,
even though the helper itself has a 0xc0 store on its other arm.
The named path loads seven bytes of chainId and five of nonce via RIP.
The helper tests the low dword for one, copies the qword at +8 to a
temporary and forwards its address in RSI with result storage in RDI.
The caller separately copies nonce from +0x60. Both calls check the same
result slot against 0x8000000000000004 and branch to the same failure path.

At each shared destination, serializer byte +10 selects between formatting
through the same string writer used for both keys and a zero arm with
a qword load, BSWAP and eight-byte write. The middle binary call forwards
(result, serializer, data, 8) in RDI/RSI/RDX/ECX. The outer two pass
(serializer, data, 8) in RDI/RSI/EDX. Thus the same optional helper shape
reaches two different downstream calling conventions.

## Attribution and limits

Assuming valid Option tags, this fits the following independent source
under `src/node115-db/vendor/` (Alloy, MIT OR Apache-2.0).

- `alloy-consensus-2.1.1/src/transaction/legacy.rs` derives camelCase,
  skips absent chain_id and annotates nonce with quantity.
  `alloy-primitives-1.7.3/src/aliases.rs` defines ChainId as u64.
- `alloy-serde-2.6.1/Cargo.toml` identifies the independent implementation.
  Its `src/quantity.rs` maps u64 to U64 and forwards Some via serialize_some.
  `ruint-1.21.1/src/support/serde.rs` uses big-endian bytes in binary mode.
  `src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs` delegates Some
  directly and writes nil for None.

The supplied 2.1.1 alloy-serde lead remains unverified. Shared codegen
does not identify an exact target package, fork, build graph or concrete
writer type. The two other helper relocations remain open for separate
growth/error path analysis. No new build, whole-function identity,
runtime behavior or progress gate is claimed.

## Offline replay

Python 3.12.14, Capstone 5.0.7 x86-64 Intel syntax, pyelftools 0.33,
macOS arm64. Run from repository root after import. Local validation ran
an identical temporary script in work/ against the read-only repository.

```sh
p=research/work-items/RE-002-node115-local23-alloy-serde-proof
python3 -B research/work-items/RE-002-node115-local23-alloy-serde-proof/verify.py >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The verifier authenticates the ELF, census and bodies archive, checks both
body hashes per pair and computes every mismatch from the bytes. Raw
agreement is 703/732 over three retained all8 placements. Each agrees at
all 232 positions outside the four-byte fields starting at 34, 149 and
231. After authentication the control rewrites only +34 in memory to
another family's valid integer writer. All three still pass the mask
and fail specifically on the independent nonce edge. No captured code runs.
