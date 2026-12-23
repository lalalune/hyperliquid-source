# RE-011 #3917 — Bridge2 and FinishedDeposit short-sequence data

Can independent Serde derives reproduce the complete diagnostic objects for
these two bridge state records across five linked copies each?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Main checked at `45bdeafe4ff102700e1fd6186ba8396f6b380345`.
The local RE-005-node115-bridge-caller-source-fields README links
lalalune/hyperliquid-source #3917 to bridge. Its identity gap remains valid
(3/4 gates). No issue API or independent live author/status verification.
The catalogue seed list is empty. The bridge catalogue scope and prior
packets supplied search leads.

## Evidence

Run at the repository root with the FDE index and cached locked dependencies.

```sh
p=research/work-items/RE-011-node115-m-bridge-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" > work/m-bridge-b.log && diff -u "$p/offline.log" work/m-bridge-b.log
```

Replay runs cargo +1.95.0 test then build with --release --locked --offline
-j2 --manifest-path "$p/Cargo.toml" --target-dir work/m-bridge-b.
Rustc 1.95.0 (59807616e), Cargo 1.95.0 (f2d3ce0bd), Python 3.12.3,
pyelftools 0.32, Capstone 5.0.7. ThinLTO, overflow checks, Serde 1.0.229
(MIT/Apache-2.0). The offline resolver refused a fresh selection of this
yanked version. Cargo pruned the existing lock from
RE-010-i3917-bridge-ownership-record-expectations for this smaller graph.
Plain release gave a 19-byte indirect jump formatter, differing from #115.
ThinLTO produces the exact 23-byte method. Only the MIT probe tests execute.

## Observations

The derive supplies both strings and their descriptors without spelling out
diagnostics in the release build. The test checks every truncated arity and
the exact arity for each record. Linked diagnostic functions load the
descriptor and vtable in consecutive RIP-relative LEAs among their references.
On #115 each selected pair is adjacent. offline.log gives actual FDE bounds,
instruction VA and bytes, descriptor register and VA, string VA, vtable
register and VA, method slot (+18 hex) and destination, raw descriptor and
string bytes. The index locates FDEs verified from .eh_frame. Capstone
decodes from each FDE start through the pair. One witness per descriptor,
without claiming exhaustive branch or reachability analysis.

Five 16-byte descriptors per type each have a zero pointer and length 31
or 38. Each resolves through one symbol-zero R_X86_64_RELATIVE to the
complete length-delimited string. Each pair of records shares one 32-byte
table with null drop, size 16, alignment 8 and one relative relocation
at +24 to 0x5c4f180..0x5c4f197. The linked Serde Expected implementation
for &str matches that entire FDE byte for byte. The two images have different
addresses. Comparison checks every raw byte and follows each pointer to its
full referent. Only the 15 eight-byte slots receive registry relocation
classification. No method masks. Six in-memory controls include the next
descriptor at 0x641d000, whose raw bytes equal the Bridge2 descriptor at
0x641cff0 despite resolving to Context, and a substituted method pointer.

## Scope and overlap

RE-001-i11363-w11n31-bridge-visitor-vtables handles zero-sized visitors.
RE-010-i3917-bridge-ownership-record-expectations handles EthEventId and
already compares three shared tables and the method. Generic &str tables
also appear in JSON evidence. New here are the ten complete descriptor and
string comparisons (505 bytes) and their paired references. No new formatter
or exclusive vtable ownership claim. The five shared tables (160 bytes)
are dependency-tagged separately within candidates.json. No data registry
overlap found. A temporary registry under work/ with source.hex and
records.json pinned passed tools/byte_progress.py load_coverage alongside
current data windows, 25/25 relocation-qualified. The source pool contains
only linked probe excerpts. Replay regenerates the pool, rows and relocation
records under work/ and compares them with this packet.

The field names and u8 types are probe stand-ins. Only the sequence diagnostic
shape is inferred. No full reader, bridge behavior, signing, whole-module
identity or gate claim. make doctor passed. make verify stopped at the
preexisting tools/elf_index.py packet digest mismatch. No shared changes.
