# RE-005 #3907 · Node #115 FeeRateMapSerde cached marker

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question for serialization worker 15 — how does an already cached top-level marker affect consumption and dispatch? The assigned unit carries MessagePack. No bincode behavior is inferred.

## Observations

[Offline log](offline.log) records unmasked ELF virtual addresses, bytes and Intel disassembly. The verifier reads the actual .eh_frame entries at 0xd54574 and 0x1085340 with pyelftools 0.32, hashes both entire bodies, partitions them with Capstone x86-64 and checks internal direct jump destinations. At 0x27667a8 the wrapper references FeeRateMapSerde, sets length 15 and calls 0x17c4630 at 0x27667b9. The length comparison with 10 takes 0x17c4644 to 0x17c4663.

The decoder loads AL and DL from reader offsets +0x20 and +0x21, writes 1 to +0x20 and tests the old AL. Only 1 falls through to the remaining-length check and marker read that update +0x10 and +0x18. Other categories jump directly to 0x17c4754. The signed dword at 0x49e228 + 4*AL is relative to 0x49e228. The log gives all 37 admitted indices and the separately bypassed sentinel slot.

## Interpretation and implementation

The [prior decoder proof](../RE-005-node115-fee-rate-map-decode/PROOF.md) starts fresh. Its post-dispatch paths apply after the following joins, with the same remaining slice and depth and a cleared category. The consumption measured from the new entry therefore excludes one marker.

- Fresh fixed maps and arrays mask to four bits at 0x17c46f7 and 0x17c471d. Cached categories 80 and 90 hex reach 0x17c47cb and 0x17c4847 respectively with DL already holding the count. For arrays the depth guard and decrement precede any element read.
- Fresh fixed strings mask to five bits at 0x17c4749. Cached a0 reloads remaining length at 0x17c4964 before joining 0x17c4968 with length in DL.
- Positive and negative fixints use category 00 or e0 and the original byte. The cached shuffle at 0x17c4768 puts category in EDI and payload in AL, joining the fresh scalar setup at 0x17c476c.
- c0 through df already use this same dispatch table when fresh. Their widths, explicit lengths or scalar classes come from category and subsequent input. The spare payload has no role in the projected result, including nil and booleans which reject as an outer type. Tests use ff for that spare byte.

The prior decoder manifest pins lib.rs, decoder.rs, README.md and frozen_decoder.rs. An initial in-place implementation passed Rust tests but failed make verify at the README digest. Those edits were reverted. The standalone src/cached.rs adapter depends only on core and the actual pinned no_std crate. Cargo compiles it via tests/cached_prefix.rs. It is not exported from the frozen library. None is a host refusal for unmodeled pairs, including sentinel 1.

The adapter rebuilds one marker and uses decode_prefix on at most 41 stack bytes. The bound is array32 plus four float64 or 64-bit integer encodings. Other numeric paths are shorter, map and extension rejection stops after the header and excess arrays stop after four values. The adapter can copy trailing bytes into scratch without counting them. Complete string and binary headers instead select a borrowed payload with no such cap. They use the prior UTF-8 and binary visitor contracts, including no payload consumption on shortage. u8 to f64 is exact for all 256 values. Tests include an array ending at byte 41, bin32 shortage and a malformed final byte of a 256-byte string.

## Evidence

Change types: non-ui

Test results: Base suite passed five tests on 5b43092ef2a0c940c8779189425159777cd00627. The codec was unchanged through edeceb922d94bc10eb052b6140adf0cb7c84fe3a. Ten tests pass per profile on the changed source. Python 3.12.3 and Rust 1.95.0 on Linux AMD64. Replay from repository root with the authenticated artifact.

```sh
p=research/work-items/RE-005-node115-part-serialization-15-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
```

Proof of change: Previously no cached entry existed. The new cached_prefix.rs adapts the repository MIT frozen_decoder.rs TSV parser and reuses the prior 925 manual and 62 scalar frozen rows for fresh tests and projects 983 nonempty rows onto cached entry, checking the frozen cursor minus one, depth, outcome and cleared cache. Four empty rows lack a marker. These projections cover 256 initial bytes and share the original evidence lineage. The separate array test changes count 4 to 5, reduces depth to 1 and corrupts the second element to c1. The corrupt case consumes three suffix bytes and retains depth 1 from 2. Eight out-of-domain pairs are refused.

Runtime logs: offline.log includes the exact cargo commands, original static transfer and rejection after replacing the real array table entry with the map displacement in memory below the digest check. No captured code ran.

Limits: This extends the prior observation contract under its existing ordinary callback and floating-point assumptions. It does not establish which callers populate this cache, native ABI or diagnostics, runtime equivalence, compiler-output identity or new registered bytes. Next trace a producer into this wrapper. No gate change.
