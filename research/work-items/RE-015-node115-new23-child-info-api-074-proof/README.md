# RE-015 #3921 — Does the query pass the margin table prefix or the whole resolver result?

Component `info-api`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`. Static offline work only.

## Evidence

The [query build](../RE-012-i3921-margin-table-query-297c430/) used an
external `view(&Resolved)`. The [child build](../RE-007-i3916-info-margin-table-view/)
used a 24-byte by-value input. The [meta collector](../RE-012-info-margin-rows-115/)
found a 32-byte producer and placed the view as a control. These already
registered functions leave a question about joining the real Rust types.
This packet replaces the extern view in the query model with an actual
conversion and tests both input shapes under the same build.

* In the #115 query, resolver call 0x297c489 writes through RDI at RSP+0xe0.
  The call at 0x297c4a0 uses that same address in RSI and RSP+8 in RDI.
  The preceding resolver slot 0x64e6dc0 resolves to 0x3c43150.
* Independently of the query operand, both meta sites 0x2eec36d and
  0x2eec7b8 use 0x64e6dc8. Their staging sequences copy value +8/+16,
  address +24 and word +56 to RSP+0xb8 through +0xd7. The ELF RELATIVE
  record for that slot names 0x2f138f0. With S from those peers and
  P = 0x297c430 + 114, S − 4 − P predicts 0x03b6a922. This is the actual
  GOTPCREL field of the query call. Its object symbol is exactly the
  defined From<Resolved> symbol in the other compilation unit.
* Passing the 32-byte aggregate by value reproduces the caller and callee
  together. Passing only the 24-byte input to the existing child conversion
  emits a copy from RSP to RSP+0x70, shifts the call field to +137 and
  grows the caller from 556 to 588 bytes. The projection uses only the
  prefix. This distinguishes these two compiler models. It cannot resolve
  a reference versus an indirect by-value ABI or name the opaque last word.
* The LSDA entry covering the tier call 0x2f13a0f selects 0x2f13a51.
  That pad conditionally releases the description (R15, RBX). The query
  entry covering the view selects 0x297c63e, conditionally releasing the
  query name (R14, RBX). Both skip deallocation on zero RBX, otherwise
  call through 0x64df4a0 to 0x635de30 with flags zero, then resume at
  0x63f0a50. This is static cleanup routing, with no induced runtime fault.

## Implementation and comparison

`build.sh` builds the unchanged `info_margin_table_bin` via its b/Cargo.toml,
locked offline with two jobs. Its main calls exercise_all and selects
tikv-jemallocator. It is a build harness only. The joined comparison uses
the resulting info_margin_table and allocator rlibs, the MIT query harness
err.rs and top.rs, and packet-local state.rs adapted from that harness.
projection.rs uses the child library's real input, output and tier conversion.
The extra collector user keeps collection out of line. Lookup and resolve
remain extern models. The link permits unresolved symbols solely to obtain
ThinLTO objects. No output program runs. All build products stay in work/.

`verify.py` checks actual PC-relative FDEs, complete instruction decoding
and internal jump destinations for the two selected ranges and the meta
peer. It compares the object CFI programs after removing trailing zero
padding and compares LSDA bytes directly. ELF VAs are used throughout.
`offline.log` records object hex, RELA offsets, types (4 PLT32, 9 GOTPCREL),
symbols, addends and observed target fields. Child text equals projection
text, so its hex appears once. The query has 528/556 equal bytes and
the projection 355/383. All 56 unequal bytes lie in fourteen four-byte
relocations. Only the query-to-projection field is independently predicted.
No machine code is patched. Two controls substitute the resolver slot
and corrupt the actual view RELATIVE addend in memory, respectively.

No new byte window or gate. Coordinator candidate is the existing query
+0x72 edge to the info view and the paired cleanup records. This does
not establish helper equivalence. In particular the search wrapper and
inner tier collector remain separate comparison problems. The child
collector previously measured 1,341 versus 1,354 target bytes. The
stand-in errors, lookup and resolver types remain hypotheses. A next
test would connect the resolver implementation to this same Rust caller.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.32
and rustc +1.95.0 (59807616e), using the flags in build.sh.

```sh
p=research/work-items/RE-015-node115-new23-child-info-api-074-proof
python3 "$p/verify.py" >work/074-replay.log
cmp "$p/offline.log" work/074-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two runs produced identical logs. `make doctor` passed. `make verify`
failed on an unrelated packet digest for src/exchange/src/perp_trade_limits.rs
at the source base. Before the Boat refresh it failed on src/evm-rpc/src/handlers.rs
at ad6844e07f14ab6dfd197ca8284240c0fc5a440e. No shared files changed.
