# RE-009 · Compact Exchange MessagePack writer at `0x3c13960`

This packet answers the third writer question in [#3923](https://github.com/lalalune/hyperliquid-source/issues/3923)
for component `abci`. An independently written Rust serializer reproduces all **6,077 bytes outside the
233 relocation fields** of the 7,009-byte writer. [fields.tsv](fields.tsv) gives its full field order.
The scope ends where the writer passes a value or iterator to a downstream codec.

The sole target is Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The investigation started from repository revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
All target observations use static ELF analysis. Only the independent tests run as native code.

## Evidence from the linked image

All addresses are linked virtual addresses, with ends exclusive. The FDE at `0xe51184` covers
`[0x3c13960,0x3c154c1)`, starting at file offset `0x3c12960`. Its code SHA-256 is
`290b189680a9d08a432c8da1c696f5975e6aa88d33bef5d40eb40248ae43d54d`.
The verifier opens the FDE through `.eh_frame_hdr`, follows its CIE reference and checks the
PC-relative start and range. All 1,466 instructions decode through the final jump. Each of 217 jumps
lands on an instruction in the same range. All 161 calls are direct.

The [state export route](../RE-009-abci-state-export-115/README.md) and
[child copy census](../RE-009-node115-abci-third-writer-field-copies/README.md) identify the caller
`0x422ed40`. At `0x422ee82` it passes an output slot in RDI, input in RSI and serializer in RDX.
The setup puts `00 04 00 01 00` at serializer offset 8, enabling name emission at offset 11.
At `0x3c139da` the writer dereferences the input into R15. The initial map or array count is one.
On the named path the key is `exchange` at `0x458fc8`. Map and array writers are `0x3d4f6d0`
and `0x3d50270`. The nested header helper `0x419a000` selects between the same two writers.
The named path checks each key write before serializing the associated value. The positional
path omits the keys. The model assumes the serializer flag remains stable.

| Enclosing field | Direct children | Where the count is supplied |
| --- | ---: | --- |
| `exchange` | 59 | inline map or array |
| `exchange.locus` | 17 | inline map or array |
| `exchange.locus.scl` | 14 | `SpotClearinghouse` |
| `exchange.locus.scl.meta` | 14 | `SpotMeta` |
| `exchange.locus.ftr` | 10 | `FeeTracker` |
| `exchange.agent_tracker` | 5 | `AgentTracker` |

[Call sites](calls.tsv) list each target FDE end, model role, referenced literal and observed R15
offsets since the preceding call. The verifier pairs keys with values and closes each record at
its decoded count. There are 120 distinct paths including the envelope key, six record-valued
paths and 114 leaves in this traversal. The parent writes 31 keys through `0x41c6110`. For 56 more,
the child supplies a literal to its first call to that key writer. For 33, the parent passes the
key to a child. The latter include two 22-byte keys whose length is supplied by `0x3d2ed00`.
All literal bytes and lengths are checked against the target. The 72 references in the parent
include record and newtype names as well as keys.

Offsets in [fields.tsv](fields.tsv) are relative to the dereferenced input. `ctx` uses the base,
the two `user_states` use `+0x3f0` and `+0x888`, and the last `msc` uses `+0x1de8`.
The zero-argument value for `locus.aux` has no storage offset. Its child `0x3d30460` clears EDX
at `0x3d304a2` and calls the array writer at `0x3d304a4`, passing length zero in either mode.
This accounts for the seventeenth Locus entry without inventing a seventeenth stored value.

A successful key or header write has discriminant 2. At `0x3c139a4` a failed header write
becomes a three-word result with tag `0x8000000000000000` and two payload words. The child
result check uses `0x8000000000000004` for success. The final success store is at `0x3c15468`.
The trailing blocks load or pack error payloads and jump back to `0x3c13d14`.
These observations constrain the model's result layout and short-circuiting.

## Independent implementation and comparison

[writer.rs](writer.rs) uses safe Rust and the standard library. It has no Cargo dependencies,
linker step, assembly, copied instructions or patched output. `State` and `Exchange` model
the pointer and compact storage layout seen by this writer. The model occupies `0x27a8`
bytes for Exchange. Storage spans and padding preserve the offsets that the writer uses.
They do not establish the native allocation size, each field's full type or the layout of
other Exchange variants. The callback boundary accepts scalar carriers, tagged and opaque
spans, and iterators over opaque rows. Public dynamic-key entry points preserve parameter
passing for helpers with a single use here. The out-of-line helpers use `black_box` to keep the
serializer reference and record tag across the isolated call boundary.

The compiler result depends on how fallible operations are grouped. In particular, the nested
record start is checked before entering each record body, and a separate inline helper serializes
each map. A direct collection variant still produces 7,009 bytes and 233 relocations but differs
at 42 ordinary byte positions across the six iterator constructions. The test rejects it.
The earlier 7,001-byte probe also failed the extent check. Neither case warrants extra masking.

| Comparison | Result |
| --- | ---: |
| Raw unplaced writer bytes equal | 6,239 / 7,009 |
| Four-byte `R_X86_64_PLT32` direct call operands | 161 |
| Four-byte `R_X86_64_PC32` literal operands | 72 |
| Total relocation bytes | 932 |
| Equal bytes outside relocations | 6,077 / 6,077 |

[writer.bin](writer.bin) is the complete unplaced `write_state` section with SHA-256
`49575bb8d4ca3a18882b0ac771b925704d5b5c0b1640974c21f83a9dde1ed584`.
[records.json](records.json) contains every differing byte offset, ELF symbol, relocation offset,
type, width and addend. The verifier checks each zero operand and `-4` addend against a specific
call immediate or RIP-relative displacement in the target. It follows every call to a checked FDE.
There are 103 compiler helper sections for 104 linked destinations. One merged 24-byte-stride
iterator section corresponds to two byte-identical functions at `0x4561fe0` and `0x4561c40`.
The six `VecDeque::iter` bodies all match raw at strides 24, 24, 96, 16, 104 and 48.
Only the parent writer is registered here.

The 24-byte CIE at `0xca6ed8` matches the object CIE exactly. The 80-byte FDE agrees in length,
range, augmentation and every CFI instruction. The CIE back-reference and initial address are
resolved separately in each image, including the object's initial-location relocation. There is
no LSDA for the writer. [records.json](records.json) retains the frame bytes for inspection.

## Reproduce

Run from the repository root with the authenticated ELF, Rust 1.95.0 and its
`x86_64-unknown-linux-gnu` standard library installed. The [offline log](offline.log) records
the Linux x86-64 run using Python 3.12.3, Capstone 5.0.7, pyelftools 0.32 and LLVM 22.1.2.
The verifier builds twice in fresh temporary directories and compares whole objects from the
same host. It then rederives all committed outputs, including the single-window shard.

```sh
p=research/work-items/RE-009-node115-abci-exchange-writer
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B -m unittest discover -s tests -p test_abci_exchange_writer_115.py -v
python3 -B -m unittest discover -s tests -p test_re009_exchange_rmp_writer_boundary_115.py -v
```

The exact object build command, with `writer.rs` copied to the temporary working directory, is

```sh
rustup run 1.95.0 rustc --target x86_64-unknown-linux-gnu --edition=2021 --crate-type=lib \
  -Copt-level=3 -Coverflow-checks=true -Ccodegen-units=1 --crate-name=writer \
  --emit=obj writer.rs -o writer.o
```

[checks.rs](checks.rs) runs 12 success traces, covering named and positional modes, present
and absent options, empty and wrapped deques, and ordered trees with duplicate insertions.
Expectations use the linked field table, including both paths with identical short keys.
Each callback in a 241-event named trace and a 121-event positional trace also fails in turn.
Every test checks the observed prefix and error. Python controls alter ordinary bytes, zero
relocation operands, offsets, addends, callee bindings, parent and child literals, iterator
bodies and unwind instructions. The log retains the rejected direct-collection comparison
and the auxiliary child comparison.

The [historical boundary packet](../RE-009-node115-exchange-rmp-writer-boundary/README.md)
previously rejected this new registration with `overlap detected: 1 registered byte windows
overlap 0x3c13960..0x3c154c1`. Its live check now admits the exact reviewed row, body and
evidence digests and generated progress line. Controls reject changes or duplicates. Its
snapshot counts, frozen inputs and twelve unexecuted fixtures remain intact.

## Remaining limits

The backend is a boundary for downstream codecs and I/O. The six row strides are observed.
Native key and value types, tree comparison order and field-specific encodings remain open.
For example the separate 131-byte auxiliary child has 10 ordinary byte differences in the
order of error-result stores in this build. No child equivalence follows just from an
identified call edge. The model does not establish an authenticated checkpoint round trip,
root computation, whole-ELF placement or runtime reachability. No component gate is requested.

The next question is whether the six collection callees emit the same key/value representation
for their deque and tree variants, beginning with `token_id_to_token` at `0x4145620`.
