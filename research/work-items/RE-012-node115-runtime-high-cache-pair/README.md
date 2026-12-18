# RE-012 · Client-cache pair cleanup on unwind

Component `node-runtime`, issues #3927 and #11360. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The analysis base is `33bcdcf2be8281aa7b9f7eca37abc9a8167e3a9a`.
Addresses are ELF virtual addresses. Static analysis and Rust compilation only;
neither captured executable is run.

## Evidence

Change types: non-ui

Proof of change: The unmatched cache update at `0x5a5d5a0` saves its
incoming pair at stack offsets +0x48 and +0x50. On the unwind path,
the instruction at `0x5a5d933` passes that pair to the FDE `0x5a51340..0x5a513a1`. This strengthens the ownership helper
beneath the cache update, whose map operations were established in
[client-cache-map](../RE-012-node115-client-cache-map/README.md).

The existing registry row `node115-fp-re008-arc-pair-drop-5a51340` remains
attributed to consensus, with the same extent and ID. This packet replaces
its placeholder-payload source and comparison, adding body/row/byte-buffer
callee witnesses and CFI/LSDA equality. The original packet is preserved at
[consensus-arc-pair-enum-drop-bytes](../RE-008-node115-consensus-arc-pair-enum-drop-bytes/README.md).
There are **zero new windows or credited bytes**. The first registration
attempt overlapped that inline registry row; the overlap guard rejected it,
and the duplicate was removed before catalogue regeneration.

The helper atomically decrements the body owner first, and the row-vector
owner second. Last-owner release dispatches through the two distinct GOT
slots below. If body release unwinds, the landing pad at offset 63
still releases the rows before `_Unwind_Resume`. Both images have the
same CFI instruction bytes and LSDA call-site table: [16,25) transfers
to +63, while [25,97) has no local cleanup. The pair is not an optional
or rejected frame; both owners are present.

| Field offset | Instruction / relocation | Target destination |
| --- | --- | --- |
| 21 | indirect call / GOTPCREL | slot `0x64e4f98` → `0x5a8d7c0` body release |
| 51 | indirect tail jump / GOTPCREL | slot `0x64e4fa0` → `0x5a8b3e0` rows release |
| 85 | unwind-path indirect call / GOTPCREL | slot `0x64e4fa0` → `0x5a8b3e0` rows release |
| 93 | direct call / PLT32 | `_Unwind_Resume` import |

The [Rust source](model/src/lib.rs) uses two `Arc` fields and compiler-generated
drop glue. It reuses the repository's MIT payload model from
[runtime-high-nv-reject](../RE-012-node115-runtime-high-nv-reject/model/src/lib.rs).
The verifier recompares the body, rows and byte-buffer Arc release helpers
(160, 155 and 57 bytes), including their operands, without registering them again.
Those checks retain the distinct body and row types rather than treating
matching masked call instructions as equivalent destinations.

[bodies.bin](bodies.bin) is the unmodified linked Rust symbol: 97 bytes,
81/81 equal outside four four-byte relocation fields. No bytes or operands
are placed from the target. [verify.py](verify.py) checks actual linker
relocation kinds and symbols, both images' instructions, GOT RELATIVE entries
and the PLT jump slot. [records.json](records.json) retains raw differences,
operand destinations, input hashes, both FDEs and the caller edge.

Test results: Linux x86-64, Python 3.12, pyelftools, rustc 1.95.0
(`59807616e 2026-04-14`), edition 2021, opt-level 3, thin LTO,
overflow checks enabled, three codegen units, tikv-jemallocator 0.6.0.
All Cargo dependencies are vendored paths. The original codegen-unit count
is unknown; three is a reproduction parameter of this small model.

```sh
p=research/work-items/RE-012-node115-runtime-high-cache-pair
python3 "$p/verify.py"
TMPH=$(mktemp -d)
CARGO_HOME="$TMPH" CARGO_TARGET_DIR="$PWD/work/cache-pair-tests" cargo +1.95.0 test --offline --locked --manifest-path "$p/model/Cargo.toml"
rm -rf "$TMPH"
python3 -m unittest discover -s tests -p test_node_runtime_high_cache_pair_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) retains the independent builds,
corruption controls and targeted offline tests. The verifier rejects one-bit
changes at every byte position on either side and all four wrong relocation
kinds. Swapping the two field types compiles to 45 bytes and is rejected
by the extent check. The Python tests additionally swap each Arc destination on both sides
while preserving the masked match.

Repository checks: `make verify`, `make catalogue`, `make catalogue-check`,
`make reproduce` and `python3 tools/byte_window_overlaps.py` pass. The original
consensus-window tests also pass (3 tests). The full `make test` run was
started and is not reported as complete here. It initially found a missing
ignored FDE index; `make fde-index` supplied it and the failing ABCI test
passes on rerun. No whole-suite success is claimed.

## Inferences and limits

`CachePair`, `Body` and `Row` are reconstructed names. Payload field names and
semantic interpretations are inherited hypotheses, not recovered source.
The first attempt placed the pair in a downstream crate: its destructor
was 103 bytes because it retained a `panic_in_cleanup` edge. Compiling the
pair and reused payload model in the same library yields the target's
97-byte body. This establishes a sufficient build arrangement, not the
original Cargo graph.

The nested body parent and certificate drops are bound as existing dependency
edges but are not reconstructed by this packet. Full payload, cache-update,
wire protocol and network compatibility acceptance remain open. No gate changes.
The next bounded question is the remaining instruction-order mismatch in
`0x5a5d5a0`, with the two release targets now independently checked.
