# RE-002 #3929 · alloy-tx-macros at the #115 RPC envelope writer

Component `vendored-crates`. Baseline `660f3513f0eb6ac9aa17afcbc452ea161940ee8c`.
Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Finding

All five outgoing serializer calls carry the 13-byte Rust enum identifier
`TaggedTxTypes`. The licensed 2.6.1 macro generates `TaggedTxTypesRef` for this
operation. This distinguishes two expansions even though both predict the
same five JSON tags. The target also calls the envelope clone helper inside
the writer, then cleans up a staged value on both return and unwind. This
supports an older cloning expansion. Exact macro release and fork remain open.

The starting RPC and fee-field bindings come from
`RE-002-node115-alloy-rpc-transaction-serialize` and
`RE-011-node115-i11361-feecaps-writer`. This packet adds the enum identifier,
full Serde argument records and variant-specific unwind bindings. The verifier
reads the ELF directly. All addresses and offsets below are hexadecimal.

## Target observations

At 299df35 the RPC helper forms RDI from RBX+30 and RSI from RSP, calling
22d9da0 at 299df3c. In this callee 22d9dbf calls 22b32a0 with the incoming
object as source and RSP+140 as destination. This is inside the envelope
writer, separate from any copy in its caller. FDE 10ef0f8 covers
[22d9da0,22da78f). Its zPLR CIE selects signed PC-relative encodings for
the function start and language-specific data area (LSDA) at 20bb00.

Each arm of the signed table at 5e960c stores four pointer/length pairs
at offsets 0,10,20,30 followed by the saved serializer at 40. RSI points
to this record at RSP+140 for Legacy or RSP for the other arms. The pairs
resolve to `TaggedTxTypes`, the Rust variant below, `type` and the wire tag
0x0 through 0x4 respectively. RDI points to RSP+2e0 for Legacy and RSP+140
otherwise. The actual slices, direct calls, LSDA bytes and half-open
coverage intervals are in [offline.log](offline.log).

| Variant | Writer call | Cleanup landing pad | Local helper | Guard offset |
|---|---|---|---|---|
| Legacy | 22da0c9 | 22da771 | none | — |
| Eip2930 | 22da4e5 | 22da707 | 2303760 | 68 |
| Eip1559 | 22da2a3 | 22da737 | 23036b0 | 78 |
| Eip4844 | 22da3df | 22da71f | 23042a0 | 0 |
| Eip7702 | 22da1aa | 22da74f | 230fec0 conditional | 90 |

For the four typed variants a memcpy through GLOB_DAT 64df508 stages
the temporary at RSP+140. The first two helpers test the matching word
by negation and branch on no overflow. The initialized high-bit-only
word overflows on negation and takes the early return. Eip4844 instead
tests for 3 at offset zero. Eip7702 compares RSP+1d0 against R12 in
the pad itself and bypasses the local call on equality. These guards
support borrowed inner fields even with an owned outer temporary.
The verifier checks the separate action-1 coverage of the four local calls
without assigning a personality or decoding the action chain.

All five action-zero pads preserve the exception in RBX and converge at
22da774. Both 22da77c and the normal path at 22da5dc pass RSP+2d0 to
23013d0. The unwind path restores RDI from RBX and calls 63f0a50, resolved
through JUMP_SLOT 64ee178 to `_Unwind_Resume`. Cleanup placement does
not establish that every helper frees memory or that an exception occurred.

## Source comparison and limits

Under `src/node115-db/vendor/`, `alloy-consensus-2.1.1/src/lib.rs`
reexports the derive used in `src/transaction/envelope.rs` at line 478.
Its package Cargo.toml requests 2.1.1 and its packaged Cargo.lock records
2.1.1. These are independent source inputs. The present
`alloy-tx-macros-2.6.1/Cargo.toml` describes a MIT OR Apache-2.0 proc macro.
Its `src/serde.rs` lines 82–125, 234–245 and 381–382 reserve the owned
tagged enum for Deserialize and serialize through borrowed references.
Its changelog lists the clone removal under 2.6.0 (#4452).
`src/parse.rs` supplies lowercase minimal tags. The comparison assumes
the identifier ordering of `serde_derive-1.0.228/src/ser.rs` in
`serialize_tagged_newtype`, including the custom Legacy path. A renamed
or independently implemented expansion could yield the same evidence.
There is no target lockfile attribution, build, runtime result, full
drop reconstruction or equivalence credit here.

## Offline replay

Run from the repository root with Python 3, Capstone 5 (tested 5.0.7,
x86-64 Intel detail mode) and pyelftools (tested 0.33).

```sh
p=research/work-items/RE-002-node115-local23-alloy-tx-macros-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The verifier pins the ordered source digests and whole ELF, logs the
unmasked writer SHA-256, and decodes the selected records without executing
the capture. Swapping the two valid ULEB landing-pad fields at 20bb5d
and 20bb3f in a private LSDA copy preserves call coverage but sends Eip2930
to Eip1559 cleanup. The semantic check rejected this with
`variant 1 cleanup mismatch`. No catalogue window comparison was used.
