# RE-001 #11363 / #3929: Content-to-Unexpected jump-table closure

Component: foundation / Serde dependency integration. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54` (assigned coordinator snapshot).
Independent MIT Rust; no imported source, no captured executable execution.

## Gap and scope

The existing `dep-vendored-crates-05.json` entry for `0x158cc00` identifies
`serde::private::de::content::content_unexpected` and compares a 258-byte
published-crate function with its RIP-relative relocation unresolved. Its
census reports 254 equal bytes, with four bytes relocation-qualified. A focused
search of packet Markdown/Python/Rust found no table rebuild for `0x467ea0`;
the seed catalogue has no address-specific record. `prior-text-record.json`
preserves the relevant existing record. This packet closes that specific data
reference using fresh independently authored source. It does not claim new
text coverage or change the registry or milestone gates.

## Observations

Coordinates are ELF VAs. Complete FDE: `[0x158cc00,0x158cd02)`.
The first instruction reads the input byte tag, then an LEA addresses
`0x467ea0`; a signed 32-bit indexed load, addition of the table base and an
indirect jump implement the dispatch. The table spans `[0x467ea0,0x467ef8)`.
Its 22 entries resolve to 21 distinct blocks inside this FDE. Input tags 16
and 17 share the Option result. Every block returns directly; no helper calls,
external tail calls, allocation or destruction occur in this function.
`raw-evidence.txt` preserves GNU disassembly and the full table bytes;
`offline.log` lists every tag, signed displacement and destination.

The tag sequence is Bool, U8/U16/U32/U64, I8/I16/I32/I64, F32/F64, Char,
String, Str, ByteBuf, Bytes, None, Some, Unit, Newtype, Seq, Map. Small integers
widen with the observed signedness; F32 converts to F64. Owned String/ByteBuf
borrow pointer/length from offsets 16/24, borrowed slices from offsets 8/16.
No owned payload is copied or freed. Container/option variants return only a
classification. Output tags 0..11 are Bool, Unsigned, Signed, Float, Char, Str,
Bytes, Unit, Option, Newtype, Seq, Map.

## Reconstruction and comparison

`dispatch.rs` defines the two independent enums and the complete conversion.
The private `#[inline(never)]` conversion plus public caller lets rustc optimize
the internal return ABI as observed in the target. The wrapper is a compilation
witness, not a claimed target function. Rust layout is compiler-specific;
this is pinned to rustc 1.95.0, not a portable ABI assertion.

The replay compiles twice with `--crate-type lib --emit=obj -C opt-level=3
-C panic=abort`. GNU ld places the compiler-produced function and table at the
observed VAs and applies the actual ELF relocations. No target bytes enter the
build; no assembly, transplanted bytes, operand masks, hand-created table or
per-entry destination patching is used. Exact comparison covers the complete
258-byte function and 88-byte table. Both independent builds must agree.
The linker discards the unused wrapper, unwind section and empty generic text
section; otherwise the latter's alignment adds two trailing bytes to the output
section. This is section placement, not truncation of a source function.
Target FDE membership is independently checked by pyelftools.

## Reproduce

From the repository root, with installed rustc 1.95.0, GNU binutils and
pyelftools; offline, no Cargo dependencies or network:

```sh
python3 research/work-items/RE-001-i11363-w11n45-content-unexpected/replay.py
sha256sum -c research/work-items/RE-001-i11363-w11n45-content-unexpected/MANIFEST.sha256
```

The replay uses and removes a temporary directory inside this packet, checks
the full target digest, and executes only its own Rust tests. Tool versions and
all resolved entries are printed in `offline.log`. Tests cover all 22 tags,
integer extremes, zero, empty owned values, float signed zero, smallest-positive-normal
boundary, infinities and NaN classification. Controls reject a one-bit change
at every compared code/table byte, both shortened and extended extents, swapped
table entries, and a source mutation that incorrectly zero-extends I8.
Invalid enum tags are outside Rust's valid-value domain and are not executed.

## Results and limitations

Initial `make doctor` and `make verify` passed; doctor reports analysis-ready,
not exact-rebuild-ready, with Ghidra unavailable. `make -j2 reproduce` passed
(`reproduce.log`). Final `make verify` passed. The broad `make test` runner was stopped after
starting its 3200-file suite; this is not a full-suite pass (`validation.log`).
`make catalogue-check` failed on an existing byte-evidence digest mismatch at
`research/work-items/RE-007-i3916-risk-tier-by-leverage/records.json`;
no shared files were changed or repaired. The packet-specific replay passed.
This is a static dependency-function/data comparison, not an execution comparison
against #115. Owner attribution is supported by the existing licensed-crate
census and the independent complete-byte match; original source names are not
recovered from symbols in the stripped target. Linker placement is known, but
whole-node linking, callers, error-formatting consumers, unwind reproduction,
other tables and whole-ELF equivalence remain open. No numerical credit or
full-scope gate is requested. Next question: close another unresolved Serde
read-only dispatch reference with the same full-entry validation.
