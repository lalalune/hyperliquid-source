# RE-011 · #3922 · eth_estimateGas cancellation

Node #115 Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice C, base da289bd28c. Who cleans up the transaction and account
overrides before first poll and after suspension?

## Evidence

- Change types: non-ui
- Proof of change: The [Rust model](harness.rs) reproduces the previously unregistered handler destructor at ELF VA 0x29eadd0..0x29eaf2f. [Records](records.json) retain the route, FDEs, raw differences, relocation bindings, call sites and helper comparisons.
- Test results: Python 3.12 with pyelftools 0.33 and rustc 1.95.0 on Linux x86-64. Two builds agreed. Shortening an account by one word retains the extent and changes instructions starting at +159. The comparator rejects truncation, an opcode change, a missing relocation and the eth_call child.
- Runtime logs: [Offline comparisons, dispatch census and 95 crate tests](offline.log). No target execution.

```sh
d=research/work-items/RE-011-i3922-estimate-cancellation
python3 -B "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3922-net-version/dispatch.py
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

## Target observations

Request poll 0x2d062f0 copies 480 bytes at 0x2d06797 and allocates and
copies a 2,208-byte frame. The LEA at 0x2d06804 selects table 0x64455c8
with alignment 16. The drop slot points to the measured body and the poll
slot to 0x2a225c0.

- At state byte +0x898 equal to 0 the destructor calls 0x29f27a0 on the
  frame base, then checks the map at +0x870. A null first word skips it.
  The control-byte scan walks buckets of 216 bytes and calls 0x29ef890
  at bucket +24. The allocator call goes through slot 0x64df4a0. If
  the first destructor unwinds, 0x29e9670 cleans up the same map.
- At state 3 it calls 0x29effc0 on +0x1e0. Both normal and unwind paths
  clear the two bytes at +0x899. Other states return directly.
- The child tests +0x240. Its initial tail jump at 0x29f0028 and saved
  input cleanup at 0x29f005f both reach 0x29ebee0. This body calls the
  same transaction cleanup, now with the map at +0x1e0.

## Interpretation and limits

The model moves the transaction and optional map into an awaited child.
A 20-byte address, padding and a 192-byte value account for the stride.
The seed, block tag, transaction niche and child storage model layout.
Their exact types and the internal polls and account cleanup remain open.

Edition 2021, -O, overflow checks, 16 codegen units, ThinLTO, batch 4
locked allocator and batch 6 driver. With the default cold inlining
threshold the destructor is 361 bytes. Setting
`-C llvm-args=-inline-cold-callsite-threshold=0` keeps the map cleanup
out of line during unwinding. This is a build hypothesis. No original
build flag is established.

329/351 bytes agree raw and 323/323 agree outside seven four-byte PLT32
or GOTPCREL fields. The 40-byte exception table matches. The input
cleanup (268/288 raw, 32 exception bytes) and optional map cleanup
(218/224 raw) also agree outside relocations. The three comparisons
share one bidirectional symbol map. There are no referenced literals,
jump tables or relaxations. Both helper bodies are witnesses only because
exclusive ownership is unresolved. The bounded census has 37 absent
candidates (61,754 bytes). Among the 15 async handler destructors only
eth_call remains. Its additional cleanup is the next question. The
full denominator stays open and no gate changes.
