# RE-011 · #3922 · Constant synchronous replies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice C, base `d23d276778`. Which values do the two registered callbacks
give the response builder, and which state do they read?

## Evidence

- Change types: non-ui
- Proof of change: Two previously absent complete FDEs now match the [Rust adapters](harness.rs). [Records](records.json) include hashes, raw differences, object relocations with destination symbols, exception tables and consuming-call witnesses.
- Runtime logs: [Offline comparisons and crate test summaries](offline.log). Neither executable was run.
- Test results: Python 3.12, pyelftools 0.33, rustc 1.95.0 ThinLTO. Both rebuilds agreed. Substituting true changes byte +88. A quantity with first limb one yields 299 bytes. Opcode corruption, truncation, missing callee and crossed encoder mappings fail on both adapters.

```sh
f=research/work-items/RE-011-i3922-static-replies
python3 -B "$f/verify.py" --rebuild
(cd "$f" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

## Target observations

The batch 4 registration chain supplies the names and descriptor VAs.
Their +32 and +40 slots resolve to the same FDE. The rebuilt consuming
shims at +24 must call their own callback even though both shims are
142 bytes with identical instructions outside relocations.

| Method | Callback ELF VA (end exclusive) | Consuming shim | Encoder | Raw equal |
| --- | --- | --- | --- | ---: |
| eth_syncing | 0x2d00f80..0x2d0108c | 0x2dd6410 | 0x22d4840 | 234/268 |
| eth_maxPriorityFeePerGas | 0x2d01090..0x2d011ae | 0x2dd5ae0 | 0x22d02d0 | 252/286 |

Neither callback reads the captured server. Both release owned parameters
before supplying the ID and response limit to the encoder. At 0x2d00fd2
the two bytes at payload +24 are 01 00, consistent with an owned false
boolean. At 0x2d010e2 the word at +24 is one and the following 32 bytes
are zero. The Rust model interprets this as an owned four-limb zero.
The response takes the incoming extensions and releases any previous map.

The verifier also checks the downstream interpretation against #115.
The call at 0x22d49ce reaches 0x260a990. On the owned arm, 0x260ab36
loads the byte after the ownership flag. A zero selects five bytes
at 0x5f144d (`false`), while one selects four at 0x459fd8 (`true`).
The call at 0x22d045e reaches 0x260a260, which takes the formatter
address 0x29fcd50 at 0x260a421. With all three upper words zero,
0x29fce4c selects a low-word loop that emits one digit even for zero.
The alphabet at 0x455d40 and prefix at 0x4790cd support `0x0`.
These are static observations of selected paths through the encoders.

The [RPC model](rpc.rs) adapts batch 7's error, extension and response
layouts. Putting the notification first gives the observed store order.
An array of four words still placed zero stores before the tags. A
four-field quantity returned across the crate boundary matches. Limb order,
type names, exact serialization and network behavior remain unresolved.

## Comparison limits

Edition 2021, -O, overflow checks, 16 codegen units, batch 4 locked
allocator and support library. Only the two unlinked Rust callback
bodies enter the registry. The 18 four-byte PLT32/GOTPCREL fields
have a bijective symbol mapping across both bodies. No relaxations,
literal references or jump tables. 486/554 raw equal, 482/482 equal
outside relocations, both 40-byte LSDA sections identical. No additional
credit for either shim or the encoders. The ownership census remains open.

The mapped inventory verifier rejected three newly registered cleanup
VAs missing from its earlier snapshot. Running its existing generator
with `--write --self-test` incorporates all five new Slice C VAs and
refreshes the registry flags on six already inventoried rows. No changes
to its generator or to any gate. The separate Slice C dispatch census
now has 37 of 89 candidates absent from the shard (63,134 bytes).
