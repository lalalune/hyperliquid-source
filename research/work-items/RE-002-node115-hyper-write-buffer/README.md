# RE-002 #11389 · Hyper WriteBuf cleanup and its VecDeque calls

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static inspection and offline compilation only. No captured executable or probe ran.

Eighteen complete 118-byte FDEs now match 2,124/2,124 bytes after placement.
The W6 Hyper 0.14.29 server probe independently produces the H1
`WriteBuf<EncodedBuf<Bytes>>` drop section already observed by the
HSE harness. Both raw compiler inputs agree on all 118 bytes and match
1,774 bytes directly across the 18 ranges. The identical code could also
arise from layout-equivalent instantiations. The replay verifies the
placement of that code, leaving each original application type open.

## Placement evidence

The replay parses all `.eh_frame` records and zeroes every one of the 357
118-byte text ranges before resolving any references. It searches for a
pair of direct calls in an external FDE. The first reaches a 420-byte
`VecDeque` cleanup and the second reaches a 118-byte range. Two fresh
compiler sections independently exhibit this pairing with the same
symbols, H1 Conn (269 bytes) and Buffered into_inner (321 bytes).
The other seven caller shapes use the same normal and unwind call pairing
inferred from their instructions. All nine offset pairs are given in
`PAIRS`. No assignment relies on address order or a nearest neighbor.
Exactly 18 addresses pass the pair checks with a single caller each.
The methods, field positions and alternatives were selected through
prior static exploration. The masked replay tests those bindings.

| VecDeque call | Number of buffers | Buffer bytes |
| --- | ---: | ---: |
| `0x152fd60` | 7 | 826 |
| `0x16ee8f0` | 7 | 826 |
| `0x24fa200` | 4 | 472 |

The three independent VecDeque witnesses use the existing
`RE-002-node115-thinlto-external-slots-link` pool. Each has a single
match outside its own +345 call to a 153-byte helper. Those three
unresolved internal calls are outside the 18 subjects and receive no
new credit. A unique 179-byte pinned body cleanup independently binds
the common allocator slot four times and the unwind trampoline once.

Each 118-byte compiler section has 98 literal bytes, three GOTPCREL
fields at +24, +69 and +106 for the allocator and PLT32 fields at +36
and +114 for VecDeque and unwind. All 90 displacements have addend −4.
The placed pool uses only these computed four-byte fields with no
instruction changes or residual masks. The replay rejects 36 alternate
VecDeque selections, 90 shifted targets and 90 omitted fields. It also
tests corruption of every raw literal and every placed byte.

## Offline replay

Use the W6 locked dependency preparation in
`RE-002-node115-hyper-axum-proto/README.md`. This packet reuses that
public API probe and its unmodified four-unit rustc 1.95.0 command
with ThinLTO, opt-level 3 and overflow checks. Replays require pyelftools.

```sh
d=research/work-items/RE-002-node115-hyper-write-buffer
b=work/target/w20-unattributed-a/w6_h2_hyper_tokio_exact
PYTHONPATH=tools python3 -B "$d/rebuild.py" "$b/release/deps"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Keep all 18 original HSE candidates in the registry history. These rows
are disjoint from the ProtoServer cleanup. This packet leaves the
complete Hyper runtime, original dependency graph, surrounding helpers,
whole-ELF equality and full-scope acceptance gates open.
