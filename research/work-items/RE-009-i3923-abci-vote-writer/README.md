# RE-009 #3923 · Shared height and digest writer at 0x41d4610

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e10c6b58c6`. Does the layout in the
[observed calls](../RE-005-node115-vote-digest-preimage/README.md)
reproduce the complete serializer, including its buffered path?

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools 0.33, Capstone 5.0.7.
From the repository root, use an empty scratch location. The verifier
copies the MIT quorum probe, keeps its Cargo manifest and lock, and
replaces the scratch app source with [vote.rs](vote.rs). The two quorum
row types preserve the prior compilation context. The profile uses ThinLTO,
16 codegen units, optimization level 3 and checked arithmetic. The hex
formatter is an unresolved Rust ABI boundary. Static comparisons only.
Neither the probe nor the capture runs.

```sh
p=research/work-items/RE-009-i3923-abci-vote-writer
q=research/work-items/RE-009-node115-abci-quorum-row-seq-element/probe
cargo +1.95.0 fetch --locked --manifest-path "$q/Cargo.toml"
python3 -B "$p/vote.py" --out work/vote-writer >work/vote-writer.log
diff -u "$p/offline.log" work/vote-writer.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x41d4610 --stop-address=0x41d4864 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x41ce7d0 --stop-address=0x41ce90c artifacts/node/115/hl-node
```

First recording added `--register`. [offline.log](offline.log) gives
the exact Cargo command and results. [records.json](records.json) pins
the source, lock, target, raw [body.bin](body.bin), RELA fields, frames
and helper comparisons. The verifier adapts the MIT
[root pair probe](../RE-009-i3923-abci-root-pair/pair.py).

## Observations

* ELF VAs, exclusive ends. The two direct calls at 0x38d2956 and
  0x38d2b36 reach 0x41d4610..0x41d4864. The writer initializes the
  config word to 0x01000400, requests a two-element array at 0x41d465b
  and loads a qword from the input for the call at 0x41d46a0.
* If the tuple still has buffered bytes after the first element, the
  branch requests an array header at 0x41d46d9, emits each byte through
  0x3d517e0, releases storage if allocated and resets the sentinel.
  The formatter call at 0x41d4784 gets the input plus 8, length 32,
  a 66-byte output buffer and a zero flag. The string and tuple finish
  calls are at 0x41d4791 and 0x41d47a4. Cleanup shares allocator slot
  0x64df4a0 with normal disposal.
* Two compilations of rmp-serde 1.3.0 `write_named` agree. One complete
  STT_FUNC against one .text FDE gives 552/596 raw and 552/552 outside
  seven PLT32 and four GOTPCREL fields (four bytes each, addend -4).
  The indexed census finds one matching start. The CIE agrees excluding
  the personality displacement, verified via its slot. FDE extent and CFI
  agree excluding record framing, CIE distance, initial address, LSDA
  pointer and trailing zero padding. The 36 LSDA bytes match directly.
* Changing a bit in each field passes masked comparison but fails
  destination validation. Changing the entry byte, removing the last byte
  and extending by one byte all fail. Serializing the inner hash directly
  gives 675 bytes and two hex references instead of one.

## Inference and remaining scope

A tuple of u64 and a Serde newtype around the hash serializer is sufficient.
The newtype lets rmp-serde's byte-only probe reject the second element
before formatting it. This explains the single formatter even on the
buffered path. Original type names and reachability of that path from
these two callers remain unknown.

The same build qualifies the array header at 0x3d50270, string writer
at 0x41c6110 and tuple finish at 0x41d3f60 outside their own relocations.
The local height element 0x41ce7d0 has the four expected destinations
and size 316, but ten bytes differ outside relocations (r14/r15
allocation). The unsigned writer at 0x3d517e0 measures 1,966 vs 626
bytes, source vs target. No helper credit. One vendored dependency window
only. Transitive calls, external formatter and allocator, final placement,
runtime behavior and ABCI identity remain open. Next isolate the u64
element's register allocation while keeping this caller.
