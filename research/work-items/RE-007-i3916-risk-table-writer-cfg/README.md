# RE-007 #3916 · Where the margin table writer diverges

Component `risk`, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `60c29ac84a`, repository MIT Rust in
`src/node115-risk-margin-table-serde`. The unregistered lead in the
[readiness ledger](../RE-001-node115-fde-residual-ledger/residual.tsv) at
0x274e900..0x274edef is **unmatched**. It has the same 1,263-byte extent
as the compiled Vec writer. There are 187 raw differences, including
branch encodings and different locations of two relocation fields.
This packet claims no byte window and changes no gate.

## Evidence

All addresses are original ELF VAs. The pair writer at 0x2290d80 passes the
table to 0x274e900 at 0x2290e51 after writing an unsigned 32-bit key.
The writer clones the map, collects tiers, writes the description, calls
0x224a250 for the sequence at 0x274eb74, and writes the collateral token.
The [tier packet](../RE-007-i3916-risk-tier-bindings/README.md) traces
that sequence helper to the Vec tier writer. These names are inferred from
typed Rust operations and static call sites.

The first difference outside compiler fields is at +653. The tier error
goes to +859 in the node and +795 in the build. Both copy 24 bytes from
the error slot to the result and test RBX. The node places the tier error
after the return. Rust puts it immediately before the description cleanup.
The description and tier error paths trade which one falls through when
RBX is nonzero. The two deallocation operands move from +827/+858 in the
object to +803/+834 in the target. An aligned relocation mask would hide
unrelated instructions. The verifier retains the original byte comparison
and checks the control flow separately.

| Offset in build | Offset in node | Interpretation |
| --- | --- | --- |
| 795 | 859 | Copy tier error |
| 817 | 793 | Release description allocation if RBX is nonzero |
| 831 | 807 | Test tier vector capacity |
| 862 | 838 | Return |
| 883 | 883 | Store collateral token error |

Seven spans cover 1,243 bytes on each side, including 104 bytes of
individually checked RELA operands. All 1,139 other span bytes agree.
The remaining 20 bytes on each side are checked as five sets of conditional
or unconditional branches including their fallthroughs. The replay compares
the spans in place without assembling a reordered body.

All 26 object fields are zero, width four, addend -4. The log shows their
symbols, both offsets, raw target instructions and destinations. Direct
calls bind to FDE starts, except the two unwind imports traced through
0x63f0a50 to the _Unwind_Resume jump slot. GOT calls bind to four RELATIVE
entries and the memcpy import. The 16-byte `collateral_token` literal
agrees. The object Location and target 0x64304c0 both resolve to the pinned
rustc path for alloc/collections/btree/map.rs at 306:46.

## Replay

From the checkout on Linux x86-64, use the following commands. The log
records the compiler, decoder versions, body hashes and raw bytes.
The verifier shares the tier packet's build settings and decoding routines.

```sh
P=research/work-items/RE-007-i3916-risk-table-writer-cfg
python3 -B "$P/verify.py"
cargo +1.95.0 test --offline --locked --lib --manifest-path src/node115-risk-margin-table-serde/Cargo.toml
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Two clean offline release builds use separate Cargo homes and target
directories. The check rejects mutations of every destination and each
changed branch displacement, a changed error load, truncation and a missing
relocation. The shim supplies the compiler's allocator ABI only. Original
block placement, allocator internals, transitive helpers, exception tables
and runtime behavior remain unresolved. No captured program ran.
