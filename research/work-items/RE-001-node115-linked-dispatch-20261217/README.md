# RE-001 · Distinguishing repeated dispatch and collection bodies on node #115

At revision `a9b8bf778d7728ff2b9dae6e297682a410db9993`, do the
same Rust object sections predict the complete instructions at every
proposed site? Can we tell the two kinds of repetition apart?

The target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked ELF virtual addresses with exclusive ends. This
independent MIT comparison uses existing compiled Rust objects and
static ELF parsing. No captured code ran.

## Evidence

Change types: non-ui

Proof of change: The seven compiled sections have 2,412 equal bytes before
placement. Applying 42 signed 32-bit displacements produces 2,570 of 2,570
equal bytes without normalization. [Raw log](offline.log) and
[per-body records](records.json) give all observed hits, offsets and hashes.
Each search tries every same-length complete `.text` start/end pair in
the parsed `.eh_frame` map, recalculating the displacements at each start.
Where several records start together the parser takes the longest end.

| Rust input | Size | Eligible starts | All complete hits, given the specified bindings |
| --- | ---: | ---: | --- |
| [RegisterReferrer inner](../RE-010-node115-referral-code-source/inner-wrappers/) | 173 | 98 | 0x285c730, 0x5342cd0 |
| [SetReferrer inner](../RE-010-node115-set-referrer-source/inner-wrappers/) | 181 | 116 | 0x23853b0, 0x532ec80 |
| [Filtered vector](../RE-007-node115-nested-key-iterator-source/filtered-vector/) calling 0x5acec10 | 369 | 70 | 0x5b90730 |
| Same object calling 0x5acf070 | 369 | 70 | 0x5b918f0 |
| [EVM read dispatcher](../RE-011-i3918-precompile-routing/dispatcher-placement/) | 1,124 | 11 | 0x38be030 |

Each dispatch adapter has two indistinguishable assignments under its
own bindings. These four first-party functions cover 708 bytes in
action-dispatch (#3924). The two collectors use the same unplaced
machine code. Switching both iterator calls to the sibling walker
rejects each proposed site. The two bodies account for 738 bytes of
shared allocation code in the risk comparison (#3916). The EVM range
(#3918) was already registered, and contributes no new extent.

## Implementation and comparison

The linked inputs above document compiler flags, Cargo manifests where
used, original object comparisons and negative findings. This step uses
their independently generated compiler sections, with no new dependencies.
The object relocation offsets must point at four zero placeholder bytes.
[compare.py](compare.py) encodes each destination plus its addend minus
the original field VA before fetching the seven target bodies. Each
`fields` row lists byte offset, ELF relocation type, addend and destination.
Types 2, 4 and 9 are PC32, PLT32 and GOTPCREL. Wrapper slots resolve via
RELATIVE entries to 0x3c193d0 and 0x3c17590. The collector check includes
two direct calls to the walker, allocation slots, memcpy, reserve and the
unwind stub. The dispatcher uses 21 references to the table at 0x646e4e0
and a memcmp slot. Dynamic symbol and slot checks are part of the replay.

Test results: All 42 separate destination changes by one byte, both walker
swaps and all 2,570 individual low-bit inversions fail equality.
[Linked bytes](linked.hex) are in record order. Offsets count decoded
bytes. SHA-256 of the decoded stream is
`30bfe62fe8205966e4fd446dd1246a1eb60c1fdb70f313b03a23512aba2a3478`.

## Reproduce

Run from the repository root with Python 3.12 and the authenticated
artifact present. The recorded replay used Python 3.12.14. The default
mode checks all generated files. Use `--write` only to regenerate them.

```sh
set -eu
p=research/work-items/RE-001-node115-linked-dispatch-20261217
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/compare.py" | cmp - "$p/offline.log"
```

## Results and limitations

These are exact comparisons at the observed layout. The slot choices
and call targets are informed by static target observations. They do
not independently predict the linker layout. Helper implementations,
panics, data, dynamic calls and other function extents remain separate.
No full module, behavior or ELF identity gate changes. The next question
is which callers distinguish the identical wrapper pairs and how their
error paths rejoin the dispatch loop.
