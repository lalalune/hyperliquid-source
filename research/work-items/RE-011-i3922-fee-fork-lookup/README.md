# RE-011 #3922 · Fee history hardfork lookup

Component evm-rpc, chain specification dependency. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 385e3aa69b54a455654e3369bcd6ae2f31a3b453. MIT. Static analysis only.

Can the fee-history lookup and the concrete fork-name method both be
reproduced including their call targets and table contents? Yes for
these two FDEs, with CFI padding differences. Both are attributed to
the vendored dependency boundary in the evm-rpc shard. No first-party,
data-window or gate credit.

## Reproduce

From the repository root with Python 3.12.3, pyelftools 0.33, GNU
binutils 2.42, rustc 1.95.0 (59807616e) and the offline dependencies
of the [LogData probe](../RE-011-i3918-evm-logdata-drops-raw-equal-115/Cargo.lock).
The replay builds that locked library with ThinLTO and uses
tikv-jemallocator 0.6.0. It compiles [lookup.rs](lookup.rs) under the
temporary crate name collect with edition 2021, -O, overflow checks,
one codegen unit, ThinLTO, save-temps and linker=true. Neither the
node nor the probe is executed.

```sh
set -eu
d=research/work-items/RE-011-i3922-fee-fork-lookup
(cd "$d" && sha256sum -c MANIFEST.sha256)
RAYON_NUM_THREADS=4 python3 -B "$d/rebuild.py" >work/fee-fork-replay.log
cmp "$d/offline.log" work/fee-fork-replay.log
for p in 2a2134c:2a2139a 2692260:2692438 26b6500:26b6582 144dcd0:144dced; do
    objdump -d -Mintel --start-address=0x${p%:*} --stop-address=0x${p#*:} artifacts/node/115/hl-node
done
```

Use --write to generate records and unplaced bodies and --register
to add the two rows with the repository shard writer. The comparison
adapts [receipt collector](../RE-011-i3922-receipt-collector/rebuild.py).

## Evidence

- Change types: non-ui
- Runtime logs: [Static replay](offline.log), [raw compiled bodies](lookup.bin), [input hashes, byte differences, relocations, tables and unwind rows](records.json).
- Test results: Both configurations were compiled twice in separate directories. The results repeat. Each selected extent rejects truncation, an opcode change, an omitted relocation and a one-byte target shift.
- Proof of change: The [previous lookup](../RE-011-i3922-evm-rpc-rebuild-fork-lookup/) measured 435 versus 472 bytes. With the real allocator and the default cold-call threshold this probe also produces 435 bytes. At an LLVM cold-callsite threshold of 80 the destructor unwind deallocation is inline and every byte agrees after placement.

ELF VAs with exclusive ends. The fee-history poll 0x2a1fd20 calls
through slot +32 at 0x2a21356 and passes the result with the same
vtable to 0x2692260 at 0x2a2136b. RSI points to RBX+0x720. The caller
checks tag 6 before testing for tag 4. The [earlier parameter analysis](../RE-011-node115-fee-history-base-fee-params/)
describes which timestamp selects an entry.

| FDE | Role | Raw equal | Outside RELA | Masked matches by length |
| --- | --- | ---: | ---: | ---: |
| 0x2692260..0x2692438 | lookup | 445/472 | 444/444 | 1 of 82 |
| 0x144dcd0..0x144dced | name | 22/29 | 21/21 | 1 of 70 |
| 0x26b6500..0x26b6582 | prior boxed drop | 118/130 | 118/118 | 87 of 585 |

At 0x2692282 the lookup calls slot +48 before testing the tree root
at +24. Each node has a count at +0x322. Name comparison at 0x26922ef
uses the common length with memcmp through 0x64dfb50, then length
ordering. Descent reads an edge at +0x328 plus eight times the index.
Equality copies 56 bytes. Empty and missing paths write tag 6.
The normal path tests the erased drop slot at 0x2692390 and skips
deallocation for size zero. Calls at 0x26923c6 and 0x269240b use
0x64df4a0 bound to 0x635de30. A panic during name retrieval reaches
0x26b6500 at 0x2692425. The helper has many masked matches and a
prior registration under a different type. Its identity here follows
the direct edge. No extra credit for it.

The concrete table at 0x64be970 has null drop, size and alignment one.
Its +32 slot points to the [prior clone](../RE-001-node115-reth-seal-clones/)
0x5bd44c0, +40 to 0x64be950 and +48 to 0x144dcd0. The latter loads
a byte and scales by eight. The probe keeps the pointer array
addressable. Its 25 R_X86_64_64 object entries resolve to the same
189 bytes of UTF-8 names as the 25 target relative relocation addends
at 0x63f5e08. All 200 length bytes at 0x45a5d0 agree, including tag
0 (Frontier) and 24 (Amsterdam). The control omits the extra reference
and uses the default inlining threshold. It emits a relative pointer
table with a 29-byte accessor but 16 differences outside its two fields.
The control drop is 99 bytes.

## Implementation and limits

The map, condition and trait-slot model reuse the MIT lookup candidate.
Only the consumed box, slot offsets and layout are inferred here. The
placeholder methods do not reconstruct the complete vtable. The probe
compiles the name method separately from the dynamic call and checks
the connection in the target. It does not establish that every caller
uses this concrete table. Rust enum values outside 0..24 are invalid.

Two new relocation-qualified FDEs, zero raw-equal, zero unmatched.
467/501 raw bytes and 465/465 outside nine signed four-byte fields
(four GOTPCREL, three PLT32 and two PC32). Each field is placed as
reference + addend minus field VA. No relaxation. Both new frame
programs differ only in trailing zero padding. The lookup LSDA has
five matching call-site rows and the name method has none. The prior
helper also matches both call-site rows. The full panic runtime,
external memcmp, allocator, unwind PLT, other trait methods, original
compiler settings, integrated link and component denominator remain
open. Next compare the receipt clone at 0x234ae90 in the same poll.
