# RE-009 #3923 · Buffered Ust row writers

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and independent Rust, based on `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The question is whether the ten omitted-by-default fields can explain all
three MessagePack row writers in the buffered path. All addresses below
are ELF VAs with exclusive ends. The node was only read as data.

## Reachability and layout

[verify_rows.py](verify_rows.py) follows four `ust` key loads, checks the
three-byte string writes and collection offsets, and verifies both row
calls in each sequence. Each advances by 96 bytes and passes +8 for the
value. These extend the [sequence comparison](../RE-009-i3923-abci-ust-sequence/)
and [upper abstraction path](../RE-009-node115-abci-high-exchange-abstraction/).

| Collection call | Sequence | Borrowed site → row | Buffered site → row |
| --- | --- | --- | --- |
| 0x2a8ba0f | 0x2253210 | 0x22534a0 → 0x2414b20 | 0x2253629 → 0x2414400 |
| 0x3c1479d | 0x4180ab0 | 0x4180d40 → 0x421f360 | 0x4180ec9 → 0x421f880 |
| 0x5480bbe, 0x5481b6e | 0x52b2230 | 0x52b24b6 → 0x54a8880 | 0x52b262f → 0x54a8da0 |

[ust.rs](ust.rs) uses the 64-byte layout from the
[Exchange reader](../RE-001-node115-l1-ust-row/). Four unsigned words
at +0, +8, +32, +40 supply `ln`, `R`, `no`, `r`. Signed words at +16 and
+24 supply `C` and `P`. The 12 time bytes at +48 compare against
`0x00f6401a, 0, 0`. A non-default value passes `Time` and +48 to
newtype dispatch. A true `f` at +62 selects marker 0xc3. The named
flag at serializer +27 controls map or array output. Both paths count
nondefaults before emitting `ln R C P t no f r a s` in that order.

The two enum fields refine the earlier layout model.

* `a` at +60 has five indices. The signed jump tables in the borrowed
  and buffered paths select `e i z u p` at indices 0 through 4. Index 0
  is omitted. The 0x2414400 caller passes a string pointer, a length
  of one and a promoted discriminant. The other callers pass the
  address of +60 to a constant-key helper.
* `s` at +61 omits byte 2. The direct helpers 0x2458220, 0x43091d0
  and 0x5676fe0 compare against one and write the one-byte strings
  `s` for 0 and `v` for 1. The buffered helpers 0x2459a90, 0x4309540
  and 0x5677940 have a nil arm for 2 and tail-jump with the present
  value to 0x24150c0, 0x4220020 and 0x54a9b20. All three 322-byte
  functions match the compiled two-tag enum outside relocations.
  This binds the [unnamed encoders](../RE-012-node115-state-encoders/)
  to the row. The earlier Option<bool> placeholder would emit boolean
  markers for present values. [wire.rs](wire.rs) rejects that encoding.

The field names follow wire bytes. The Rust type names, transparent
wrappers, precise unsigned source types and application meanings remain
inferences. The date type is a compatible model. The outer comparison
does not establish native timestamp formatting for arbitrary dates.

## Rebuild and replay

Run from the repository root on Linux x86-64 with rustc 1.95.0
(59807616e), LLVM 22.1.2, Cargo 1.95.0, a C toolchain, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. The builds use separate empty
Cargo homes and the [locked local harness](../RE-006-node115-orderbook-twap-writers/harness/).
Source inputs and scratch dependency hashes are in [records.json](records.json)
and [compiler.json](compiler.json). Only the new Rust tests are executed.

```sh
p=research/work-items/RE-009-node115-abci-ust-fields
bash "$p/build.sh" work/ust-buffered-a
bash "$p/build.sh" work/ust-buffered-b
python3 -B "$p/verify_rows.py" work/ust-buffered-a work/ust-buffered-b
python3 -B "$p/verify_rows.py"
python3 -B -m unittest discover -s tests -p 'test_abci_ust_fields_115.py' -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first comparison originally used `--save`. The script
invocation without build directories replays the saved compiler outputs
against the pinned ELF. [offline.log](offline.log) contains the two
test runs per build and the comparison output.

[build.sh](build.sh) uses edition 2021, optimization level 3, checked
overflow, ThinLTO, two codegen units for the Rust probe, and
`-Csave-temps -Clinker=true` for unplaced object capture. It modifies
only scratch copies of rmp 0.8.14 and rmp-serde 1.3.0. It isolates
marker conversion, leaves constant fixstr conversion eligible for
inlining, and outlines integer, length, tuple and newtype calls.
A black-box barrier retains the Result of dynamic string writes for
non-fixstr lengths. This keeps the caller's error check visible when
LLVM can otherwise infer a Vec write always succeeds. No serialized
bytes or error values are substituted. The two profiles retain different
reserve instantiations and model constant versus runtime `a` keys.
The first five fields use Serde's default no-op skip_field when absent.
These choices are compiler context hypotheses specific to MessagePack.

## Comparison and limits

| Buffered FDE | Raw equal | Equal outside RELA | Fields |
| --- | --- | --- | --- |
| 0x2414400..0x2414b20 | 1,712/1,824 | 1,700/1,700 | 31 |
| 0x421f880..0x421ff92 | 1,708/1,810 | 1,690/1,690 | 30 |
| 0x54a8da0..0x54a94b2 | 1,715/1,810 | 1,690/1,690 | 30 |

[bodies.bin](bodies.bin) concatenates the complete 1,824-byte and
1,810-byte STT_FUNC sections. The last two targets reuse the second
section. The only masks are 91 four-byte PC32 and PLT32 operands
with addend −4. Every native destination is checked against
[cases.py](cases.py) and the originating compiler symbol or literal.
The CIE and the entire 80-byte FDE match after placement of the
CIE reference and initial PC. These frames carry no LSDA. The
repeat check ignores only build-specific symbol suffixes and the
object-local CIE position. The underlying CIE, frame program and
code bytes are compared in full.

The verifier rejects 5,080 fixed-byte mutations, 91 redirected
operands and six length changes. Changing `no` to `on` in source
changes bytes +818 and +819. Changing `r` to `q` preserves the whole
machine body but fails literal resolution. Rust tests cover all 1,024
subsets in both header modes, growth from multiple capacities, signed
and unsigned boundaries, epoch omission and each enum tag.

The three new application windows total 5,444 bytes. No helper or
borrowed row credit is requested here. In these builds the length,
marker, abstraction and two-tag enum bodies agree outside relocations.
The integer, time, dynamic string, optional-field and growth helpers
have different lengths. Their actual comparisons and hashes remain in
the evidence. No full-link, runtime or component gate is requested.
The remaining question is how the borrowed writers preserve the
fallible one-byte allocation and second capacity check.
