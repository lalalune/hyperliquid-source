# RE-011 · #3922 · JSON-RPC error conversion

Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice A. The converter at `0x1705060..0x170517c` occupies **284 bytes**
according to its .eh_frame FDE. This resolves the 290-byte build in
#3922. The sibling message packet's 288-byte description includes four
trailing INT3 bytes outside this FDE.

## Static observations

R_X86_64_RELATIVE binds GOT entry `0x64e2230` to the converter. This is
the error exit used by the store and fee-history paths documented in
RE-011-i3922-store-block-x-partial and RE-011-node115-fee-history-range-rows.
The input pointer arrives in RSI and the output pointer in RDI.
The byte at input offset 0 selects a signed-offset table at `0x47e2fc`.

| Input byte | Entry relative to function | Action |
| --- | --- | --- |
| 0 through 36 | +50 | Copy 96 bytes at 16-byte alignment, then delegate through GOT slot `0x64e2238` |
| 37 | +150 | Select -32001 |
| 38 | +124 | Select -32005 |
| 39 | +131 | Select -32005 if the low word (32 bits) at +8 is 1, otherwise -32603 |

The last three arms call `0x174c930` at `0x1705105` with EDX zero.
The target helper digest agrees with RE-011-i3922-api-error-message.
They write 6 for -32603 or 7 otherwise at +48, the signed code at +52,
the returned string at +24 and the words 2 and 0 at +0 and +8.
The normal and exceptional exits check the tag again before dropping
the nondelegated payload at `0x17041e0`. The two normal comparisons
use equivalent unsigned thresholds (above 36 and below 37).

## Rebuild and comparison

From the repository root with Python 3, pyelftools and rustc 1.95.0 run

```sh
p=research/work-items/RE-011-i3922-api-error-convert
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild
```

The verifier sends convert.rs to rustc on stdin with edition 2021,
-O, overflow checks, one codegen unit, --emit=obj and
`-C llvm-args="-enable-gvn-memdep=false -simplifycfg-sink-common=false"`.
Only the relocatable .text.convert section enters bodies.bin.
No linking, operand placement or execution is involved.
Default optimization keeps the tag in R15 and emits 290 bytes.
Disabling GVN memory dependence alone gives a reload but emits a
288-byte body with a different return block order. The second option
also suppresses sinking common instructions in SimplifyCFG. These
are sufficient settings. The original build settings remain unknown.

257 of 284 bytes agree before masking. All 256 bytes outside seven
four-byte compiler relocation fields agree. Six symbols map bijectively
to six destinations, with two calls to the same destructor. All four
PC32 table entries target the same function-relative offsets on both
sides. There are no referenced string literals. All four LSDA call ranges
and landing pad offsets agree at `0x197374`. records.json retains the
raw differences, masks and destinations. offline.log records two rebuilds,
five compiler variants and five corruption tests per run.

## Inferences and limits

The missing-IP and rate-limit names follow the message builder's strings.
The 37 delegated variants, nested payloads, interior mutability, metadata
and output types model layout and ownership. Their exact Rust definitions
are unknown. The Cell models the optimizer's aliasing constraints. Removing
it yields 292 bytes. The local message boundary retains a flag argument so
the compiler must pass false here. The extern functions describe ABI
boundaries only. This comparison excludes the helper bodies, delegated
codes, other cleanup paths, CFI, exception action types, and component
identity. New code is MIT.
