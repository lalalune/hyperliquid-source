# RE-005 · #3912 · Compact MultiSig MessagePack writer

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The scope is the single writer at `0x3d37e80..0x3d3852d`, file offset `0x3d36e80`.
All target observations came from static reads. Only the local test crate ran on generated
inert vectors. No keys, user signatures, transactions, network, or captured execution.

## Evidence

Two fresh Rust 1.95.0 offline builds at base `8707c1e5ddce4c6bedd22ad23cd6d958c9df8bab`
plus this packet produced the same [relocatable object](writer.o), [unplaced function](writer.bin)
and immediate referent results. The [run log](offline.log) contains the two builds, synthetic tests,
static replay, corruption checks, xrefs and section-level archive diagnostic. The full archives
differed in the debug sections of 62 native allocator objects. Reproducibility here covers the
writer object and its evidence. The [comparison](comparison.json) retains both sets of raw and fixed
differences, the actual symbol indices, addends, operand results and both unwind records.

| Rust source | Extent | Raw equal | Equal outside compiler fields | Fixed differences |
| --- | ---: | ---: | ---: | ---: |
| [Previous constructor](../RE-001-node115-p06-multisig-hash-bytes/src/lib.rs) | 1,709 | 1,467 | 1,455 / 1,557 | 102 |
| [Staged constructor](src/lib.rs) | 1,709 | 1,569 | 1,557 / 1,557 | 0 |

The new source changes all and only the 102 formerly differing bytes at offsets `0x183..0x1f0`.
The relocation sets are identical. There are six PC32, twenty PLT32 and twelve GOTPCREL fields
of four bytes each with addend −4. All contain zero in the object. No operand was filled with a
target address. The prior unqualified body and [offline evidence](../RE-001-node115-p06-multisig-hash-bytes/offline.log)
remain in their original packet. [prior.json](prior.json) preserves the exact pin5 shard.
The optional scratch proposal retains its original id with that full window in `prior_candidate`.
No other window is proposed.

## Observed behavior and scope

* The Action dispatcher calls through slot `0x64e8f88` at `0x36c5944`. The writer calls
  `0x36c5720` at `+0x23` for the nested payload. Its error path copies the aligned error value.
  The success path clones 72-byte records, constructs five fields, allocates the `02` prefix,
  then appends the compact MessagePack encoding. The observed literals and callee identities
  support chain id, user, collection, outer signer and the inner binary vector, in that order.
* [flow.py](flow.py) decodes both complete bodies. All 355 instruction starts, 44 local
  branch edges and 38 operand spans agree. This checks linear decode and local destinations,
  without an assertion that every instruction executes. The target FDE is at `0x125a460`,
  CIE at `0x103d604`, LSDA at `0x304804`. The repository unwind parser normalizes the address
  fields, including the Rust personality pointer. The 32-byte CIE, 68-byte FDE program and
  augmentation, personality, 38-byte LSDA and all six site rows agree. No padding exception.
* The archive resolver finds 30 agreeing immediate references, including all six data
  literals. Six calls to registered `write_str` at `0x41c6110` and one to registered
  `serialize_newtype_struct` at `0x419f340` have different local bodies (target/local
  1,270/1,184 and 935/1,383 bytes). `0x36c5720` has an explicit local test double
  (851/129 bytes). These eight references are retained as limitations. Helper checks
  cover immediate destinations only. No helper, raw placement or whole-node credit.

## Reconstruction and controls

The MIT source adapts the earlier packet's real vendored Cargo dependencies, 418-variant
error model and two out-of-line users of the bytes serializer. After cloning the collection,
the writer stages the nested bytes, chain id and user, then assigns the collection and
outer signer before serialization. This selects the observed store order without inline
assembly. Field declaration order still controls the wire format. This is one possible
Rust construction. Staging defaults, extra users and the error model serve as compiler probes.

The [synthetic tests](src/tests.rs) check an independent byte expectation at lengths
0, 255, 256, 65,535 and 65,536, sixteen inert entries, distinct address fields, nested
error propagation and layout. The [offline tests](../../../tests/test_action_wire_multi_array_115.py)
reject changed stores, filled operands, a field-name mutation, corrupted unwind data,
missing or overclaimed destinations and a wrong call displacement that passes the byte mask.

## Reproduction

From this checkout on Linux x86-64 with the pinned Rust toolchain and a fresh scratch path,
run the following. The first command builds two isolated static libraries and tests the probe.
The second resolves the actual archive symbols again. Omitting both commands still allows
offline replay against the retained object. Capstone 5.0.7 is only needed for the disassembly check.

    d=research/work-items/RE-005-i3912-multi-array
    bash "$d/build.sh" work/multi-array-builds
    python3 -B "$d/writer.py" --builds work/multi-array-builds
    python3 -B "$d/writer.py"
    python3 -B "$d/flow.py"
    python3 -B -m unittest discover -s tests -p test_action_wire_multi_array_115.py -v
    (cd "$d" && sha256sum -c MANIFEST.sha256)

To export the single proposed window, add `--candidate work/candidate-helper.json`
to the replay command. The checker never edits the shared registry. This packet covers a
relocation-qualified function only. Full action dispatch, recursive serialization, executable
placement and complete node equivalence remain separate gates.
