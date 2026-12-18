# RE-008 #3926 · What do the RPC request and peer timeout rows share?

Consensus diagnostics, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c4898211e5. Static only. Addresses are ELF VAs and ends are
exclusive. This extends the [clocked writer comparison](../RE-008-node115-clocked-consensus-records/README.md)
through both foundation rows and the shared serializer. No new byte
credit or gate change.

## Evidence

The two producer labels lead to distinct complete .text FDEs. The
[offline log](offline.log) gives incoming E8 bytes, full object and
target text, individual operands, hashes, branches and unwind results.

| Label and call | Writer and row call | Row | Hex input | Query offset |
| --- | --- | --- | ---: | ---: |
| Received rpc request, 0x5a77eb9 | 0x4e3e650, 0x4e3e7e9 | 0x50e55f0–0x50e5ad1 | 32 | 64 |
| Peer timed out, 0x59f8b0e | 0x4e40220, 0x4e403ad | 0x50e7170–0x50e7645 | 20 | 56 |

Both rows serialize the timestamp through 0x4fcd860, then open a second
array. The label slice is at row offsets 16 and 24. Both hex calls
take input at offset 32, pass 66 or 42 bytes of scratch space and clear
R8D. Slot 0x64e4d08 resolves to 0x2eabb50. The label and hex text pass
through 0x50a3510. Calls at 0x50e57da and 0x50e734e pass the last
element to **0x4faed00**. The common success path closes both arrays
and appends LF before calling 0x14c37f0.

At 0x4faed37 the first value address is query +32. The 11 bytes at
0x91997f spell `after_round`. The call at 0x4faed4c reaches 0x50783d0
and then 0x54282a0 at 0x5078482. The second value is at query +0.
The 16 bytes at 0x455420 spell `until_block_hash`. At 0x4faed71 the
call reaches 0x5073b20, which passes 66 and 32 to 0x4e1c250 at
0x5073bf9. Thus the field order on output reverses the in-memory
order. The two outer hex strings differ in width while both final
hashes use the same width. The names of the Rust types, including
Query and the registry's ReplayRange, are inferred. No on-wire RPC
encoding or timeout behavior is inferred from a log row.

## Implementation and comparisons

[rows.rs](rows.rs) adapts the MIT clocked writer and
[latency row](../RE-008-node115-latency-row-types/README.md) probes.
[build.sh](build.sh) uses the locked RE-012 tuple workspace, chrono
0.4.38, serde_json 1.0.154, itoa 1.0.11 and jemalloc. Scratch changes
keep collect_str out of line and use the shared
[event decimal adapter](../RE-008-node115-event-json-row/decimal.rs).
The extra narrow user keeps raw hex generic. PIE, overflow checks,
O3, eight node codegen units and ThinLTO produce the following whole
STT_FUNC results twice with shared dependencies.

| Function | Rust / FDE bytes | Raw equal | Equal after placement |
| --- | ---: | ---: | ---: |
| Request 0x50e55f0 | 1267 / 1249 | unequal | unequal |
| Timeout 0x50e7170 | 1255 / 1237 | unequal | unequal |
| Query 0x4faed00 | 281 / 281 | 257 | 281 |
| Hash field 0x5073b20 | 430 / 430 | 399 | 430 |
| Round field 0x50783d0 | 486 / 486 | 423 | 460 |
| Raw hex 0x4e1c250 | 260 / 260 | 237 | 260 |
| Escape 0x50a3510 | 552 / 552 | 516 | 552 |
| Decimal 0x54282a0 | 322 / 322 | 292 | 320 |

[check.py](check.py) follows ELF relocations from each row through the
field writers. Each of the 101 four-byte fields is a PC32, PLT32 or
GOTPCREL with addend −4. The replay checks zero placeholders, symbol
roles, displacements and destinations. Equal extents use endpoint minus
field VA minus four. No other bytes are masked. The four complete
placements total 1,523 bytes and were already registered. Helpers beyond
the lane are checked only as dependencies. Two equal-length helpers
retain differences and two unequal rows have no aligned score.

* The earlier pair of 18-byte gaps persists. The compiler emits
  `mov r12,[rsp]` and `mov rsi,[r12+16]` twice, after the opening
  bracket and after the closing label quote. Each follows a store
  of RSI to [R12+16], with only two label loads intervening in the
  first case. Under the model's disjoint serializer and vector storage
  the loads recover the existing values. No branch can enter between
  either store and its following capacity comparison. The replay
  checks all 293 and 291 target instructions with these four extra
  instructions on each Rust side, including branch destinations.
  All 25 calls per row have corresponding cleanup targets or no pad.
  Each CIE agrees outside the personality displacement. CFI differs by
  an 18-byte PC advance. LSDA bytes differ. The six helpers have
  matching CFI after omitting record references and trailing zero padding.
* The round field exchanges two independent loads and swaps RBX and
  R14 for the vector and digit count on the copy and reserve paths.
  The unsigned decimal bound uses `>= 21` in Rust and `> 20` in #115.
  See also the [separate number build](../RE-008-node115-consensus-number-fields/README.md).
  Rebuilding Round with i64 preserves all seven other unplaced bodies.
  Following the decimal relocation now selects a 366-byte function.
  This discriminates unsigned from signed formatting in this model.
* The controls reject short and long bodies and selected one-bit
  mutations, including every row call placeholder, the reloads,
  field references and the decimal comparison. The replay checks
  literal contents and Location suffixes and coordinates. Path prefixes,
  complete vtables, allocator, formatter, sink and other helper internals,
  and whole-ELF and exception-section identity remain open.

## Reproduce

From the repository root on x86-64 Linux with rustc 1.95.0, LLVM
22.1.2, Python 3.12, Capstone 5.0.7, pyelftools 0.33 and cached locked
Cargo inputs. Only offline compilation and static inspection run.

```sh
p=research/work-items/RE-008-node115-query-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/rows.rs"
bash "$p/build.sh" >work/query-rows.log
cmp "$p/offline.log" work/query-rows.log
```

Next, can the inner tuple be optimized before the outer serializer
while retaining the later reload after the hex call and the query
error test? One codegen unit in the initial probe removed that test.
