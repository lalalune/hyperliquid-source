# RE-005 #3929: executable deque96 sizing comparison with real scalar helpers

- Component: serialization; worker 4. New MIT evidence/model only.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base and exact focused inventory/seed records: `inputs.json`.
- Complete original ELF-VA FDE: **0x24e8860..0x24e8a78 (536 bytes)**.
- Result: executable complete Rust candidate with real checked-overflow behavior
  and independently compared helper implementations; **enclosing identity false**.
  No registry, production, generated file, gate or coverage-total changes.

## New gap addressed and provenance

The coordinator snapshot's codec-closure inventory leaves this function
uncompared. `RE-001-i3907-r6w38-deque96-size-abi` recovers its layout and supplies
an ABI probe plus a semantic model that maps overflow to `Err(Overflow)`.
Its explicit next question is a full-function build with real writer/result
interfaces. That is the gap addressed here; the prior layout and operation-order
observations are context, not new credit. Current packet READMEs and the
byte-window registry were checked before selection. Seeds contain no candidates.
The earlier worker's dated-deque packet concerns a different target and is untouched.

`model.rs` adapts the repository's MIT size-frontier-wave1 harness. Its ordered
varint placeholder and opaque four-word stand-in are replaced by executable
implementations, with no `black_box` stand-in in any recovered helper body.
`probe.rs` independently composes the complete deque codec. `black_box` in its
entrypoint retains build instantiations only. Application type names and the
last octet's meaning remain unknown; no cryptographic operations are performed.

## Evidence and complete-function comparisons

`observations.json` is freshly extracted from authenticated target bytes. It
records actual FDE extents, full body hashes, every direct branch and call,
RIP-relative references, and the focused caller at `0x2702730..0x27027fd`.
Its call instruction at `0x27027d1` reaches the selected deque function.
`target.asm` contains just the complete selected body. Branch destinations are
checked as decoded instruction boundaries; there is no whole-node xref census.

The size sequence is count-prefix, then for each 96-byte row: fixed 20 bytes,
four compact words from +24, four from +56, then one byte at +88. The count
uses `0x29360e0`; the groups use `0x2788050`, which calls that scalar four times.
An empty deque still contributes one prefix byte. Fixed additions check overflow;
marked integers count their marker before their payload. These established
stages now execute using real Rust `+=` with overflow checks, including panics,
instead of converting the panic to a codec error. Earlier stages remain committed.

Two fresh sequential builds using rustc 1.95.0 reproduce all three complete
function sections and their actual ELF relocations:

| Function | Compiler / target length | Comparison |
| --- | ---: | --- |
| Complete deque candidate | 529 / 536 | Extent mismatch; zero aligned credit |
| Four-word helper, `0x2788050` | 151 / 151 | 135/135 non-relocation bytes equal; 139/151 raw bytes equal |
| Ordered scalar sizer, `0x29360e0` | 155 / 155 | 147/147 non-relocation bytes equal; 147/155 raw bytes equal |

The helper matches qualify this executable candidate's dependencies; they are
already known target windows and earn no new denominator credit. The enclosing
candidate is **not** truncated, padded or aligned for byte credit. Its five
compiler references correspond in order to the count helper, two word-helper
calls, overflow location and overflow GOT slot. `comparison.json` preserves
every compiler symbol, offset, relocation type/addend and target reference.
The raw unmodified compiler sections are retained as three small `.compiled.hex`
files. No target bytes enter compilation or linking.

Only the actual four-byte operands are excluded for the two equal-extent helper
comparisons: four PLT32 calls in the word helper; one PC32 location and one
GOTPCREL panic reference in the scalar. Call targets are checked separately.
The panic slot is the actual RELATIVE relocation `0x64df520 -> 0x1681da0`.
Both target panic locations and their path/line/column are retained. The
candidate's source-location data points to this new model, so location-data
identity is **false**; masking an operand does not resolve that difference.
No reference is independently placed. The native panic backend is not rebuilt.

Initial flat/tuple candidates measured 530/532 bytes; making the generic
Encode boundary explicit yields 529. Tested generic codegen partitions 2, 4,
8 and 16 yielded 527/529/529/529 bytes. None is accepted as target identity.
The committed build uses three partitions and at most two LLVM threads. These
experiments are build observations, not recovered original compiler settings.

## Replay and checks

From repository root, offline, with installed Python, Capstone, pyelftools,
GNU readelf and rustc 1.95.0:

```sh
python3 -B research/work-items/RE-005-i3929-serialization-rebuild-deque96-full/replay.py
```

No arguments are required. Replay reads the target only as ELF data; only newly
compiled authored checks execute. It writes transient files under ignored
`work/deque96-full/`. `--record` explicitly regenerates this new packet's exports.
No old packet, git object, Cargo graph, network or source checkout outside this
repository is needed. Exact tool versions and compiler flags are in
`validation.json`; no Cargo dependencies are added.

`checks.log` retains debug and optimized test output (elapsed-time text alone
is normalized for replay). Both profiles test the **same generic candidate**:

- 6,160 real VecDeque capacity/count/rotation cases, checking logical ordering,
  complete wire bytes, retained destination prefixes and size/writer parity.
- Seven count-prefix lengths through 65,536; literal scalar boundaries at
  250/251, 65535/65536, 2^32-1/2^32 and u64::MAX, including both byte orders.
- All 34 writer refusal positions for two records, with exact retained bytes,
  error payload and first-error stopping. These are generic Writer controls,
  not a claim that the target SizeWriter normally returns such errors.
- 127 actual checked-overflow/panic cases against independently calculated
  stage boundaries, including marker retention and fixed-addition failure.
- Six compiled mutations rejected: absent count, reverse rows, absent tail,
  wrong marker, wrong threshold, and unchecked fixed-addition wraparound.
- 306 single-byte corruptions rejected in the equal-extent helper comparisons,
  including altered call/data displacements below the whole-file hash check.

Required repository commands are `make doctor`, `make verify`, `make reproduce`
with verbose logs under `work/i3929-*.log`. The final packet log records their
outcomes, default replay, isolated-path replays, manifest and diff checks.
Full-suite and catalogue checks remain assigned to the coordinator.

## Remaining gaps

The seven-byte enclosing extent difference, register allocation and stack-layout
differences remain unresolved. The compatible record and error types are not
recovered original declarations. Error tests do not establish all native error
variant layouts. No complete writer-pass native identity, source-location-data
identity, allocator/panic-backend closure, linked placement, unwind/LSDA identity,
application attribution or whole-node equivalence is claimed. This is a complete
executable candidate plus helper comparison, not a completed RE-005 task.
Next: resolve the enclosing generic-codegen difference without weakening the
real scalar helpers or substituting target machine code.
