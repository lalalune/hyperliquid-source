# RE-001 #3929 · Signed actions from batch to expiry

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. ELF virtual addresses, exclusive ends.
Reference catalogue and source baseline 6190e92a5d678a5e106554e0d31f6503214fd4a0.
This extends the [margin inventory](../RE-001-node115-l1-margin-closure/README.md).
No gate requested.

## Callers and ownership

[closure.py](closure.py) checks incoming branches and address references
over 135,313 decoded .text FDEs. [summary.json](summary.json) records the
eight sets of callers, outgoing edges and competing expiry allocation.
The only observed caller of each batch writer is the pair writer at
0x531d660. The [gossip study](../RE-012-node115-gossip-replay-bundles/README.md)
identified its shared value. Three adjacent keys at 0x9251f0, 0x9251fe and
0x925209 agree with the derived Batch serializer. The two implementations
read a Vec at +0, nonce at +24 and broadcaster at +32. They lead separately
to 0x52a3940 and 0x5283290.

Although both sequence bodies are 908 bytes, the borrowed instance calls
0x59230d0 at three sites then 0x5923510 at 0x52a3b9b. The owned one calls
0x5923510 at all four sites. The two functions have distinct object symbols
and swapping them leaves four unmasked differences. Both use Location
0x64a46c8, whose relocated path at 0x43ec7e ends in rmp-serde/src/encode.rs.
The line and column are 525 and 17 in both builds and target. Path bytes and
length differ. These are rmp-serde collect_seq instances, despite both
appearing as action-wire leads in the previous held list.

The [signed envelope study](../RE-005-node115-signed-envelope/README.md)
established the inputs and field order. [envelope.rs](envelope.rs) checks
the 360-byte stride and all six offsets at compile time. The skipped zero-size
marker models aliasing and carries no wire bytes. The writers read their
map flags at +11 and +27. They emit three required fields plus the present
vault, true frontend flag and present expiry. The owned expiry helper embeds
the two pieces of expiresAfter at +67 and +84. The borrowed helper at
0x59d83a0 already has an abci allocation with different referents. Its only
observed caller is 0x59230d0. Leave that allocation unchanged for review.

## Compiled results

| FDE | Allocation | Raw equal | Equal outside fields |
|---|---|---:|---:|
| 0x59230d0..0x5923341 | action-wire | 551/625 | 549/549 |
| 0x5923510..0x592390c | action-wire | 952/1020 | 944/944 |
| 0x52a3940..0x52a3ccc | vendored-crates | 862/908 | 856/856 |
| 0x5283290..0x528361c | vendored-crates | 864/908 | 856/856 |
| 0x59d92b0..0x59d9417 | vendored-crates | 343/359 | 343/343 |
| 0x53cad70..0x53caf0b | node-runtime caller | 370/411 | 363/363 |
| 0x53cb060..0x53cb361 | node-runtime caller | 730/769 | 721/721 |

[comparison.json](comparison.json) keeps full object and target bytes,
relocation sites, bindings and unwind records. [bodies.bin](bodies.bin)
concatenates unlinked compiler output. The first five are registration
candidates in fp-action-wire and dep-vendored-crates-06. The two runtime
callers are external evidence only. Total 4,672/5,000 raw, 4,632/4,632
outside 92 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
No placement. [verify.py](verify.py) checks actual destinations separately,
including the hex helper via GOT 0x64e4d08 and unwind import via PLT.
CFI matches after excluding length, CIE link, PC, terminal zero padding
and LSDA and personality addresses. Both sequence LSDAs match. No proof
of final frame placement, personality implementation or complete helper
identity. In particular the owned Action serializer gives 10,602 vs
10,614 bytes and the owned signature gives 667 vs 860. The borrowed Action
and signature match outside relocations. The seven matches span two builds
with different codegen unit counts. This does not establish one linkable
configuration or the original types.

Each selected profile was built twice. Removing the first mask or flipping
one bit at any byte position fails comparison or destination checks.
The alternate default predicate leaves 27 differences in each envelope.
Using the other 12-unit writer leaves six differences for Envelope and
four for Batch. See [offline.log](offline.log).

## Proposed counts

[members.tsv](members.tsv) lists disjoint FDEs, evidence, shape, one xref,
data slots, source locations and decoder strings. Apply the reference
catalogue over the parent proposals, then the two packets on vacant ranges.
Retain only explicit packet results when an old registration disappears.
In particular a removed comparison can return to open. Allocation changes
outside these eight scopes are in summary.json. These are provisional
work counts. Inherited placement, shared-source and competing claims
remain subject to review.

| Component | Proposed | Raw | Reloc only | Unequal length | Other difference | Open |
|---|---:|---:|---:|---:|---:|---:|
| action-wire | 3862 | 744 | 3107 | 0 | 0 | 11 |
| action-dispatch | 672 | 29 | 578 | 0 | 0 | 65 |
| exchange | 686 | 241 | 437 | 0 | 0 | 8 |
| orderbook | 1067 | 227 | 836 | 0 | 0 | 4 |
| risk | 881 | 365 | 505 | 5 | 1 | 5 |
| assets | 655 | 119 | 531 | 0 | 0 | 5 |
| fees | 362 | 76 | 283 | 3 | 0 | 0 |
| vaults | 247 | 125 | 121 | 0 | 0 | 1 |

8,432 proposals in 3,494 normalized shapes give 1,926 raw, 6,398
relocation-only, nine failed and 99 uncompared. Distinct addresses
stay distinct even when branch and RIP displacement normalization groups
them. 18 partial or non-FDE registrations are excluded. Direct branches,
address-taken code, relocated pointers, vtable candidates and uncertain
tails are followed successively with the parent's stopping rules.
3,856 additional reachable extents remain outside. Dynamic dispatch,
non-FDE ownership and whole-ELF closure are open. Next check the
65 dispatch gaps and the borrowed expiry helper's different referents.

## Replay

Run at repository root on Linux x86-64 with the pinned Git objects and
both preceding L1 packets. Python 3.12, Capstone 5.0.7, pyelftools 0.33,
GNU ar, rustc 1.95.0. The MIT probe uses the existing locked RE-010 harness,
serde, rmp-serde 1.3.0 and external allocator declarations. ThinLTO, -O,
overflow checks, 12 units for borrowed Envelope and Batch, 16 otherwise.
The build remaps the checkout to /probe for dependency paths.
No archive, node or visor is executed.

```sh
p=research/work-items/RE-001-node115-l1-envelope
bash "$p/build.sh"
python3 "$p/verify.py" >work/envelope.log
cmp "$p/offline.log" work/envelope.log
python3 "$p/closure.py" >work/envelope-inventory.log
cmp "$p/inventory.log" work/envelope-inventory.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_identity_readiness_115.py tests/test_component_denominators_115.py
python3 "$p/register_windows.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check
make reproduce
```
