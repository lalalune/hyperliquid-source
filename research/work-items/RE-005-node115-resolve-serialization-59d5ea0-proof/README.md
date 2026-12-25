# RE-005 #3907 · Header decoder and BlockParent dispatch

Worker resolve-serialization-59d5ea0. Linux x86-64 node #115 only.
Base 9ec5f780ecdb112366fdb99e1096568d990782c7.
Artifact artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Boundary and ownership

The full FDE at 0x139e17c spans 0x59d5ea0..0x59d6516 (1,654 bytes).
Its CIE is 0x103d604 and the LSDA is 0x3e1390. The replay follows normal
edges and exception entries to all 318 instructions. The two terminal
calls are treated as nonreturning. Three disjoint FDEs at 0x4fb7760,
0x4fbb010 and 0x5b56660 call this entry at +0x9f after calling 0x5821020.
Each compares the returned first word with 1 << 63 and branches away on
inequality. The target error exit writes that sentinel and a 32-byte
error starting at output +8.

The evidence supports a consensus header Decode specialization crossing
the bincode-fork boundary. The embedded name identifies the parent enum,
not the outer type. Header, author, transactions and individual round names
are layout hypotheses. No ownership transfer or new registration requested.
The seed catalogue is empty and byte-coverage.json has no row starting at
this entry in the inspected snapshot. The full denominator stays open.

## Observations and reconstruction

* 0x581fec0 claims 20 bytes, reads the slice and returns success tag 18.
  Next the decoder passes 0x4e182e0 to 0x5824340. That vector reader calls
  0x5821250 for length and invokes the callback through r14. The callback
  calls 0x5821430. Cleanup scales capacity by 32. The success stores put
  the vector at +0, the 12-byte result of 0x4ece880 at +0x110 and the
  initial 20 bytes at +0x11c. The catalogue identifies the time decoder
  as chrono UTC and 0x5821150 as the u32 decoder.
* After that u32 succeeds, 1 branches to 0x59d60e4, zero falls through
  to 0x59d5faf and other values reach 0x59d6127. The latter uses error
  tag 5, the found integer, BlockParent (11 bytes at 0x938666) and range
  0..=1 at 0x451270. The success output starts its parent at +0x18.
* Zero calls 0x5968d20. This reads five u64 values, an array and a map
  via 0x4de6470. One calls 0x5968f10, which itself calls 0x5821250,
  0x5968d20, 0x58258f0 and 0x4dbf950. It is followed by 0x4e05180,
  whose Option<Qc> name at 0x917451 and call back to 0x5968d20 anchor
  the QC interpretation independently. The TC occupies 144 bytes and
  its optional QC follows at output +0xa8. The QC and TC error niche
  is high bit plus one, the optional result uses high bit plus two.
* On option failure the decoder drops the TC at 0x59532f0 before the
  vector cleanup. On unwind from the option, landing pad +1577 also
  drops it. A second unwind goes to +1595. The time call uses +1620,
  while QC, TC and normal TC drop use +1601. The tag call has no
  landing entry. The replay checks the seven LSDA rows and the calls
  covered by their ranges. The corruption control reverses the JE for
  variant one in memory, preserving instruction boundaries and bypassing
  the digest check for this test.

## Compiler evidence and limits

The new object-only Rust probe uses the repository MIT Decode core from
RE-008-node115-consensus-bincode-decode-and-staking-byte-matches,
certificate layouts adapted from RE-008-node115-consensus-identity-batch-28
(source/messages.rs) and the sized allocator excerpt from batch 21
(source/node.rs). External Rust calls mark unimplemented time, vector,
TC, integer, block and map dependencies. Only the SliceReader instance
is studied. No linking or execution of those declarations. The tag reader
models little-endian variable integers. Short-read side effects and
timestamp internals remain unverified.

Rust 1.95.0, O3, PIE, overflow checks, ThinLTO flags and 16 codegen units
produce 1,644 bytes. All 297 instructions before cleanup entry +1577
correspond in sequence, with identical branch offsets and destinations.
Ten non-reference instructions differ in scheduling, register selection
or exchange of stack slots +0xa0 and +0xa8. The first non-relocation
difference is +702. The compiler time landing pad at +1603 spills the
pointer and shares vector cleanup. The target has a separate register
path. The last two relocations move. The full comparison counts 1,522
raw-equal bytes, 56 same-offset relocation bytes, 68 other unequal bytes
in the overlap and ten excess target bytes. Raw equality includes chance
equalities in relocation fields. No bytes were patched or inserted.

The unplaced Option<Qc> and digest callback bodies reproduce all 342 and
111 non-relocation bytes respectively. Both already have catalogue rows.
The QC candidate is only 398/494 bytes and remains unresolved. Earlier
experiments with an opaque throwing tag reader produced 1,644 bytes with
different register allocation. Separate-crate ThinLTO also gave 1,644.
O2 gave 1,635 and raising LLVM tail-merge-size to 5 gave 1,662 in the
profile probe. None established full identity.

offline.log includes object hex and body hashes. Each relocation row gives
source offset, kind, addend, exact ELF symbol, target field offset and
observed destination or GOT slot in reference order. Only coincident
four-byte fields are excluded from the other-differences count. No linked
identity or independent GOT placement claimed. Helper addresses are
observations, with the shared QC call corroborated by the option reader.
No additional byte credit, whole-ELF result or gate change.

## Evidence

Change types: non-ui
Test results: From repository root run the commands below on Linux AMD64.
Proof of change: Full FDE and LSDA reconstruction, three callers, compiled
dispatch comparison and negative control in verify.py.
Runtime logs: offline.log is the deterministic static replay. No captured
binary execution, signing, networking or runtime data.

```sh
p=research/work-items/RE-005-node115-resolve-serialization-59d5ea0-proof
make doctor
make verify
python3 "$p/verify.py" > work/resolve-59d5ea0.log
cmp "$p/offline.log" work/resolve-59d5ea0.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
