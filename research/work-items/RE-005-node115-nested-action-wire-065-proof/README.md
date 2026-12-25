# RE-005 #3912 · Signature sequence fields in two #115 Action decoders

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested checkout `b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e`. Only this packet changes.
The new result binds two generic serde callers to the Signature sequence, distinguishes
their two U256 implementations and follows the returned byte origins across the calls.

## Prior evidence and uncertainty

The seed list is empty. The FDE TSV supplied candidate bounds. The verifier reads
the actual PC-relative FDE starts and extents in .eh_frame, checks the registered
body digests and consumes each entire instruction stream with Capstone 5.0.7.
RE-010-alt-action-deserializers already uses the callers as basis for both U256
rows. RE-002-node115-deps-wave-content registers both callers as deserialize_struct.
RE-005-i3912-buffered-actions already identifies the first primitive-types location
in other payloads. None of those facts alone distinguishes r from s here.

Recomparison against those packets' bodies.bin, using only the recorded object
relocation widths as masks, finds 283 and 263 unequal bytes in the two 4,276-byte
callers and 16 and 13 in the 251-byte callees. All 575 differences are within
648 relocation bytes. offline.log shows unmodified four-byte fields in hex at
object offsets for the direct visitor and U256 calls and all four callee operands
(ELF types 4 PLT32, 9 GOTPCREL, 2 PC32). The two earlier visitor calls per
caller are outside the sequence proof. No synthetic linking or coverage change.

## Observations

| Caller | Inline first visitor | Second field call | Same visitor inside callee | Expected pair | Shared location within pair |
|---|---|---|---|---|---|
| 0x39dda60 | 0x39de2a3 | 0x39de36b to 0x41fa8a0 | 0x396e260 | 0x6472c58 | 0x6483b40 |
| 0x573c490 | 0x573ccd3 | 0x573cd9b to 0x57c19d0 | 0x56955e0 | 0x64af3a8 | 0x64b08b0 |

* Input tag 0x14 leads to an iterator with base and count from +16 and +24.
  The empty path loads a pair with R_X86_64_RELATIVE addend 0x4587c0 and length
  32, spelling `struct Signature with 3 elements`. Separate one-byte field
  references in the caller spell r, s, v. The sequence reads at stride 32.
* Both first and second field paths test visitor tag 9, compare the returned
  width against 33, zero 32 bytes and call memcpy (GLOB_DAT 0x64df508) at
  buffer + 32 minus width. Both bounds branches in each pair reference the
  same 24-byte Location and slice_index_fail through 0x64df570 to 0x16817e0.
  Both Locations resolve to 0x44f098, length 64, primitive-types/src/lib.rs
  line 97 column 2. The independently vendored 0.12.2 line invokes
  `impl_uint_serde!(U256, 4)`. This identifies the macro site without assuming
  an oversized input can pass the visitor.
* The first field's four loads survive across the second call in registers and
  spills. Its swaps occur after the u8 decode. The second field's swaps happen
  inside U256 before two SIMD transfers. Its nonzero result goes directly
  to error tag 1 without reading v. On the three-element success path the
  output has tag 0, reversed padded bytes at +8 and +40, then one byte at +72.

## Interpretation and limits

This matches Signature in src/node115-alt-trading-action-deserialize/src/types.rs
and the bytes.rs adapter calling the dependency-free u256/Cargo.toml child via
From<&[u8]>. The child stands in for conversion only. widths.rs is a test driver
including that exact source. It emits little-endian limb bytes for prefixes of
1 through 32 including the empty prefix. No compiled production excerpt is
introduced. check.py propagates byte labels along selected static paths and
checks both maps against all 33 driver outputs. It rejects a flipped low bit
in a private copy of the extracted Location relocation addend and two exchanged
s byte origins after the call. Only the test driver runs.

The trace assumes the registered string visitor, u8 decoder, drop and memcpy
contracts. It does not reconstruct their internals, the map path, all error
variants, unwind behavior, signing, or any outer Action dispatch. It proves
neither unique Rust source identity nor whole-function placement. Coordinator
candidates for separate data comparison are the two 16-byte Expected pairs,
two 24-byte Locations and 32-byte literal above (112 bytes with no overlap
in the tested data catalogue). No new membership or gate requested.

## Replay from checkout root

```sh
make doctor
make verify
p=research/work-items/RE-005-node115-nested-action-wire-065-proof
python3 "$p/check.py" >work/065-replay.log
diff -u "$p/offline.log" work/065-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Python requires pyelftools and Capstone. The driver uses rustc +1.95.0
--edition=2021 in a temporary work directory. No Cargo graph or network required.
