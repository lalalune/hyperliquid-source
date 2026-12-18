# RE-012 #3921 · Meta lookup and margin tables

Component `info-api`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `e7fab072d86e78e8d03a538312e5fa391c6afba2`. All coordinates
are linked ELF virtual addresses. Static analysis and unlinked Rust
comparisons only. No captured code or generated probe runs.

## Evidence

The [poll placement](../RE-012-i3921-info-api-reference-placements/meta-polls/README.md)
identifies request 3 as meta. The [mapped inventory](../RE-015-node115-info-api-mapped-inventory/inventory.tsv)
lists the handler as a state reader and the projection as a residual.
The [earlier by-name trace](../RE-015-node115-nested-info-api-006-proof/README.md)
followed the row pointer but left the producers and compiled comparison open.
This packet follows the same row into market and margin-table collection.

* 0x2978d40 calls 0x29b5660. Calls at 0x29b56eb and 0x29b5e8c lead to
  0x2a54310. Its 0x2a544b4 and 0x2a548ac call the 341-byte handler.
  At 0x297b77b a byte length below 101 admits lookup. The other path frees
  a nonempty allocation and stores length at +24 before tag 0x158.
  The original identity model used an index and a placeholder response.
  Here 0x64e6a68 selects 0x446af70 with state +0x1330. On tag 0x1a2
  the handler forwards the returned row at +8 and state +0x90 through
  0x64e5090. All other resolver tags propagate.
* The slot resolves to 0x2f18a60. At 0x2f18aab the market collector gets
  a span of 32-byte entries, index zero and the row twice. At 0x2f18aba
  signed negation overflow distinguishes the tree representation from
  two deque spans with 72-byte stride. The call at 0x2f18b7d passes the
  72-byte cursor to 0x2eed5f0. The classifier at 0x3c07600 receives
  state +0xd8 and row +0x58. The response preserves the latter word,
  with 24 bytes of markets and 32 of tables preceding it. The classifier
  result is unused. A classifier unwind releases tables then markets.
* In the table builder 0x2eed62e calls 0x2eec2d0. This helper reads
  **four-byte** keys at 0x2eec33a and 0x2eec787. Both 0x2eec36d and
  0x2eec7b8 use 0x64e6dc8, bound to the
  [margin table view](../RE-007-i3916-info-margin-table-view/README.md).
  Counts 0 and 1 skip sorting. Counts 2 through 20 select 0x2ed9ee0,
  larger counts select 0x2eee970 through 0x64e8b68. At 0x2eed656 the
  deduplicator compares adjacent 32-bit keys at stride 56. The matched
  swap retains the last payload in each equal run in sorted order.
  Only the **post-deduplication** count above 64 selects 0x2f08780
  and the high-bit sentinel. Otherwise 0x2ee0960 shrinks the deque.
  The table builder is allocated here for this specific meta path,
  independent of ownership of the generic helpers.

## Implementation and comparison

[handler.rs](handler.rs) reuses the MIT error type and check_len_g from
src/info-api/identity/model. Taking the owned name and compiling its peers
in a separate crate reproduced the length/tag order and allocator tail
jump. The initial external-call probe was 333 bytes. [peer.rs](peer.rs)
models the state prefix and uses a one-shot Option for staging the cursor.
[collectors.rs](collectors.rs) adapts the earlier
[token reader probe](../RE-012-info-token-annotations-115/notes.rs) to
whole-row swaps and a narrower key. The external large sort and row
operations are unresolved. The scope of the temporary cursor matters
for stack reuse. The extra shrink and small-sort users retain outlined
calls. The comparator token passed through black_box models a closure
argument. These are compiler hypotheses. Opaque fields, type names,
padding, Rust enum choices and original source boundaries remain inferred.

| Selected complete FDE | Build | Equal raw bytes | Fields | Equal placed bytes |
|---|---|---:|---:|---:|
| 0x297b760..0x297b8b5 | direct | 317 | 6 | 341 |
| 0x2f18a60..0x2f18c00 | direct | 392 | 7 | 416 |
| 0x2eed5f0..0x2eed747 | tables | 304 | 11 | 343 |

Zero raw-equal, three relocation-qualified, zero unmatched over these
three selected bodies. [bodies.bin](bodies.bin) contains the **unplaced**
Rust objects' text excerpts. [census.json](census.json) retains raw,
target and placed bytes, symbols, all compiler fields and unwind records.
The registration delta references only these three bodies. Each recorded
zero field gets S − 4 − P in a separate comparison buffer, using the slot
for GOTPCREL and the destination for PLT32 or PC32. Placement is
target-informed. Final equality has no masks. The checker follows
RELATIVE slots, two libc imports, the unwind PLT, and both navigate.rs
Location records including file pointers and coordinates. Changing each
destination by one or flipping each body's initial opcode must fail.

Eleven additional complete FDEs are controls only. They total 2,984/3,166
raw, all 3,166 placed with 46 fields. No extra registry entries for them.

| Build | Control functions |
|---|---|
| direct | 0x2f19720, 0x2f19790, 0x2ee1bb0, 0x2f0d370, 0x2f0a4d0 |
| markets | 0x2ee5820, 0x2ee9350, 0x2ee0960 |
| tables | 0x2eea240, 0x2eee190, 0x2eee2a0 |

The two 120-byte market drops count as separate addressed controls,
with no twin credit. Across the 14 comparisons, LSDA call-site bytes
match including absent tables. CFI differs only by four trailing nop
bytes at 0x297b760, 0x2f19720, 0x2ee1bb0 and 0x2ee5820. The direct
projection's two collector calls bind to short forwarding functions.
Their 6 and 61 bytes differ from 253 and 343. The other profiles recover
those two callees separately. They produce projections of 393 and 409
bytes. Enabling branch folding gives a 337-byte table builder, disabling
it gives a 259-byte market collector. The records preserve these failures
without truncation. With 64-bit output keys instead, the tree step at
0x2f0a4d0 stays 958 bytes but differs in 39 bytes after placement. The
first differing operand at +99 changes 72 to 120. The deque boundary
check compares 1,785 span splits with circular indexing including empty,
exact-end, head equal to capacity and wrap.

The 197-byte resolver still differs from 254, especially the empty
registry failure and drop. The market fold is 497 versus 519, small
sort 204 versus 239, and the table row collector below the builder is
a 6-byte stand-in for 1,675. The selected objects do not form a linked
graph. Original ABI, remaining data and helper identities, personality
and CIE, dispatch vtables beyond prior evidence, behavior and whole-ELF
identity remain open. No gate change. Next reconstruct 0x2eec2d0
against the two calls into 0x2f138f0.

## Reproduce

From repository root with a populated locked Cargo cache on Linux x86-64.
See [offline.log](offline.log) for versions, hashes and results. The
prior annotation collector, token reader, timed reads and query cleanup
packets supply the ELF, unwind and placement checks. Use fresh output
directories. The final loop checks the committed records without rewriting
them. Initial capture used --write on the first build.

```bash
set -e
p=research/work-items/RE-012-info-meta-by-name-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p"/*.rs
for d in work/i18e work/i18f; do
 test ! -e "$d"
 cargo +1.95.0 build --manifest-path research/work-items/RE-012-info-query-cleanup-115/Cargo.toml --release --offline --locked -j5 --target-dir "$d"
 deps=$d/release/deps
 for mode in direct markets tables; do
  out=$d/$mode
  mkdir -p "$out"
  flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out")
  rustc +1.95.0 "${flags[@]}" --crate-name model --crate-type=rlib src/info-api/identity/model/src/lib.rs
  flags+=(--extern model="$out/libmodel.rlib" -L dependency="$out")
  units=(-C codegen-units=4)
  extra=()
  if [ "$mode" != direct ]; then units=(-C codegen-units=16 --cfg collectors); fi
  if [ "$mode" = tables ]; then extra=(-C llvm-args=-disable-branch-fold); fi
  rustc +1.95.0 "${flags[@]}" "${units[@]}" --crate-type=rlib "$p/peer.rs"
  rustc +1.95.0 "${flags[@]}" "${extra[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern peer="$out/libpeer.rlib" -L dependency="$deps" "$p/handler.rs"
  (cd "$out" && ar x libhandler.a $(ar t libhandler.a | grep -E '^handler\.(handler|peer)'))
 done
 (cd "$d" && sha256sum {direct,markets,tables}/handler.*.o >meta.sha256 && wc -l meta.sha256 && sha256sum meta.sha256)
done
diff work/i18{e,f}/meta.sha256
for d in work/i18e work/i18f; do
 out=$d/wide
 deps=$d/release/deps
 mkdir -p "$out"
 sed 's/u32, Value/u64, Value/g' "$p/peer.rs" >"$out/peer.rs"
 flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out" --extern model="$d/direct/libmodel.rlib" -L dependency="$d/direct")
 rustc +1.95.0 "${flags[@]}" -C codegen-units=4 --crate-type=rlib "$out/peer.rs"
 rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern peer="$out/libpeer.rlib" -L dependency="$deps" "$p/handler.rs"
 (cd "$out" && ar x libhandler.a $(ar t libhandler.a | grep '^handler\.peer') && sha256sum handler.peer*.o)
done
for d in work/i18e work/i18f; do python3 -B "$p/census.py" "$d"; done
```
