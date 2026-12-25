# RE-002 #3929 · Which #115 decoder calls follow the darling-based envelope derive?

Vendored-crates, darling. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `1a3048ca50b0642b0019abc9224c719faa258de4`.

## Observations

The two consumers at ELF VAs 0x22def80 and 0x5ae6250 each contain a typed
jump table and a separate fallback chain. The earlier
`research/work-items/RE-002-legacy-bytes-abi` identifies the legacy slot.
Here the four other arms can be bound twice per consumer, even though the
compiler placed the bodies out of tag order. The table below gives inferred
names and observed call destinations. The last column is the first result
load displacement relative to the output pointer passed in RDI, in bytes.

| Tag | Source variant | 0x22def80 | 0x5ae6250 | Offset |
|---|---|---|---|---|
| 0 | Legacy | 0x1431c20 | 0x1431c20 | 0 |
| 1 | Eip2930 | 0x2987a00 | 0x4e2c2d0 | 104 |
| 2 | Eip1559 | 0x2987130 | 0x59fa850 | 120 |
| 3 | Eip4844 | 0x29875e0 | 0x59fa430 | 160 |
| 4 | Eip7702 | 0x2986c90 | 0x59f9f90 | 144 |

Both entries test length RDX before reading [RSI]. A clear high bit consumes
one byte in the local slice. Tags 0 through 4 index signed 32-bit offsets
relative to 0x5e99a4 or 0x93ccdc. Tags 5 through 127 select the 18-byte
`unexpected tx type` literal with R14D=5 and R12D=9. A set high bit preserves
the original pointer and length in R15/R14. Each fallback attempt writes
that pair to a distinct stack slot and passes its address in RSI. Following
the failure edges gives the same helpers in tag order. Legacy retries on
2, then NEG overflow and three equality tests select the 64-bit minimum
signed value. Exhaustion sets R14D=5, R12D=10 and EDX=0. These are local
register observations. Empty input takes a separate branch before dispatch.

## Source interpretation

Under `src/node115-db/vendor/`, the MIT darling-0.23.0 and darling-0.24.1
facades re-export their corresponding derive macros. The package lock of
alloy-tx-macros-2.6.1 selects 0.23.0. In its src/lib.rs and src/parse.rs,
EnvelopeArgs uses FromDeriveInput and FromVariant parses envelope attributes
with a FromMeta variant mapping ty to u8. Its src/expand.rs emits typed
dispatch and a fresh candidate per fallback attempt, ending in
UnexpectedType(0). The variant order comes from alloy-consensus-2.1.1
src/transaction/envelope.rs and the high-bit rule from alloy-eips-2.1.1
src/eip2718.rs. This explains both caller shapes, including the distinction
between typed zero and unconsumed fallback.

The separate serde_with_macros-3.25.0 package lock selects 0.24.0 and its
requirement allows 0.24.1. Neither that route nor 0.21.3 is established by
these callers. The independent src/node115-db/Cargo.lock has no darling entry.
Package locks describe individual source snapshots. Equivalent handwritten
code or another macro revision could produce these branches. The node's
host dependency, version and compiler flags remain unresolved.

## Replay

From repository root, offline, Python 3.12.14, Capstone 5.0.7 x86-64 Intel
syntax with detail, pyelftools 0.33, captured on macOS arm64.

```sh
p=research/work-items/RE-002-node115-local23-darling-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The log records unmasked FDE window hashes, raw table offsets, call sites,
candidate slots and retry edges. The verifier reads the two .eh_frame
records and shared CIE encoding directly and resolves the legacy RELATIVE
relocation. All 10 typed/fallback pairs agree across 20 calls. Swapping
entries 2 and 3 in each decoded table preserves valid branch destinations
and fails at tag 2 in both cases. No artifact writes or target execution.

Static scope ends at the selected branches and calls. No build, byte
equivalence, full helper validation or progress gate claimed. Can independent
build records distinguish the derive revision from an equivalent implementation?
