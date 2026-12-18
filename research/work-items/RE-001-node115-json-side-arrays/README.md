# RE-001 #3929 · Two-element arrays in indented JSON

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4ddc99e94e32507510b0fae91ec86b6a3d2aefd0. Foundation allocation,
vendored-crates dependency. Do the empty-attribution S3 rows below
instantiate serde's fixed-size array writer? Static analysis only.

## Evidence

ELF VAs, exclusive ends. The .eh_frame ranges agree with S3, including
the gaps before the next functions. The .text E8/E9 search checks
instruction alignment from each caller FDE. Each writer has one direct
caller and two calls to the same element serializer.

| Writer | Caller | Site | Stride | Element VA | Object / node element bytes |
| --- | --- | --- | ---: | --- | --- |
| 0x22f71e0..0x22f7454 | 0x23f8640 | 0x23f86e7 | 32 | 0x23f93d0 | 204 / 518 |
| 0x22f7750..0x22f79c4 | 0x2539490 | 0x25398a8 | 16 | 0x2bb4270 | 277 / 720 |
| 0x22f79d0..0x22f7c44 | 0x23f75c0 | 0x23f7667 | 32 | 0x23f91c0 | 204 / 518 |
| 0x22f7c50..0x22f7ec4 | 0x2bb1680 | 0x2bb1725 | 32 | 0x2bb1fb0 | 204 / 573 |
| 0x22f81c0..0x22f8434 | 0x2bbdf50 | 0x2bbe205 | 32 | 0x2bbf0d0 | 204 / 733 |

Each writer increments the depth at +24 with an overflow check, emits
an opening bracket and newline, repeats the indentation bytes, calls
the first writer, then emits comma and newline before the second.
The second element pointer advances by the immediate at function +275.
The pair of PLT32 fields at +232 and +437 encodes the element destinations
above. Errors return early. Success calls 0x2331920 with descriptor
0x200. The [snapshot analysis](../RE-012-snapshot-array-finalize-115/README.md)
describes its depth and closing bracket transitions. All 17 direct
users of that finalizer are recorded.

The first and third rows connect registered OrderBookCore serializers
to the [Levels encoders](../RE-006-node115-orderbook-serde-types/README.md).
The second connects a collect_seq specialization to the registered
[UserTokenLegState encoder](../RE-002-i3929-p12-trading-state-rematch/README.md).
The generic array operation is the same across these uses. The last two
element identities and the original source type spellings remain open.

## Implementation and comparison

The comparator copies the locked MIT [L4 harness](../RE-006-i3921-l4-snapshot-serialize/harness)
into ignored scratch space. [elements.rs](elements.rs) supplies layout
representatives. [pins.rs](pins.rs) retains their encoders and the
serde_core 1.0.229 Serialize implementations for [T; 2]. The other
users and growing vectors keep the shared helpers separate. A plain
array probe in isolation had yielded 616 bytes with two extra stores
and different reloads. The retained u64 array gives 788 bytes against
749 at 0x22f7460 and receives no credit.

Two local builds agree on the selected bytes and records. Five distinct
target FDEs, zero raw matches, five relocation-qualified matches.
Each agrees on 588/628 bytes raw and all 580 bytes outside twelve
four-byte ELF RELA fields. Total 2940/3140 raw, 2900/2900 outside
60 fields. [bodies.bin](bodies.bin) stores each unplaced body once,
at offsets 0 and 628. The full FDE scan finds four 32-byte-stride
instances and one 16-byte-stride instance. Swapping the two compiled
bodies fails exactly at +275. No source or target padding is compared.

The remaining 346 bytes at offset 1256 are serde_json 1.0.154
Compound SerializeSeq::end. This matches 0x2331920..0x2331a7a with
310 raw-equal and 310/310 outside nine fields. The existing
[tuple end comparison](../RE-005-i3912-alt-serializers-u10/README.md)
already covers this FDE. The two trait paths cannot be distinguished
by this body. No duplicate registration.

[census.json](census.json) gives the unplaced symbols, hashes, raw
differences, FDEs, masks, call operands and data bindings. PC32, PLT32
and GOTPCREL fields all have addend -4. The ser.rs source suffix and
line/column agree for increment (1979,9), invalid state (524,42) and
decrement (1989,9). The diagnostic at 0x5ea9e8 agrees literally. The
memcpy slot names memcpy, and the three panic slots resolve through
RELATIVE entries. CFI instruction programs agree modulo trailing
DW_CFA_nop, with zero augmentation length and no LSDA. Controls reject
truncation, a flipped opcode and individual redirection of all 69
operands, including those of the supporting finalizer.

The reserve helper at 0x231e050 differs in extent (127 vs 142), as do
the element writers in this probe. Original types, nested helper and
panic bodies, indirect users, CIE linkage, placement and whole ELF
identity remain open. No vtable operand was observed in these six
functions. No acceptance gate change. Next isolate the u64 pair's
decimal writer and its inlining conditions.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7, rustc 1.95.0 and cached locked dependencies.
Cargo release uses checked overflow, ThinLTO and two JSON codegen
units with RUSTFLAGS=-Csave-temps. Neither the probe nor node runs.

```sh
p=research/work-items/RE-001-node115-json-side-arrays
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

[offline.log](offline.log) records the run. Use --record to regenerate
the evidence, then --register and make catalogue to register.
