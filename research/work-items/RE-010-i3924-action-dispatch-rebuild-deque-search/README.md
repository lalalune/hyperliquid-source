# RE-010 #3924: native display-name deque key search

- Component: action-dispatch; worker 18; static Linux x86-64 node #115.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source/reference snapshot: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`, coordinator/w11.
- Claim: independent Rust recovery of complete normal-return search semantics,
  focused caller ownership, static checks and an **unmatched** compiler comparison.
  No acceptance gate or additional function-coverage credit requested.

## Gap and overlap

The existing display-name core delegates removal at `0x2c76413` to
`0x2dcd870..0x2dcdd07`; that function calls this search at `0x2dcd96c`.
The independently recovered core previously used synthetic removal callbacks.
This packet supplies the native deque search dependency, not the entire removal.
All addresses here are linked ELF virtual addresses, not runtime addresses.

Inspected action-dispatch implementation paths in research/components.json,
seed-candidates.json (no inferred address seeds), the display-name state/path
records, core-ownership and tree-cursor packets, and foundation map-search and
same-destination-duplicates records. Foundation work previously compared this
address using generic integrated map builds; the duplicates packet lists it as
having no retained compiled source/placed body. That prior comparison is not a
new discovery here. New work is the explicitly authored native ABI recovery,
search outcome and duplicate-selection fixtures, caller-specific ownership and
self-contained root replay. The logical display-name crate uses BTreeMap rather
than this 48-byte native row representation. Previously delivered dying-cursor
work is deliberately not repeated or restored. No prior evidence is modified.

## Replay

Run from repository root, offline, on the authorized Linux checkout:

```sh
make doctor verify > work/w18/doctor-verify.log 2>&1
python3 research/work-items/RE-010-i3924-action-dispatch-rebuild-deque-search/replay.py
sha256sum -c research/work-items/RE-010-i3924-action-dispatch-rebuild-deque-search/MANIFEST.sha256
git diff --check
```

Python with pyelftools and Capstone 5.0.7, rustc 1.95.0
(59807616e 2026-04-14), GNU binutils 2.42. Builds are sequential. Replay writes
only ignored work/w18/deque-search; no required arguments. Authoring-only
`--record` saves original.tsv, compiler.txt and comparison.json. No target
binary, extracted target instructions, node/visor runtime, network or service is
executed. Only locally compiled independent Rust fixtures run.

## Observations

The whole target FDE is `0x24c9000..0x24c91fd` (509 bytes). Replay authenticates
the entire artifact, checks actual .eh_frame extents, decodes the complete body,
checks internal branch destinations and the two caller edges above. This is a
focused call chain, not an all-caller census. It establishes a display-name
use of a shared collection helper, not exclusive first-party source ownership.

RDI addresses four words: capacity, backing pointer, head, length; RSI points
to the 20-byte search key. Rows have stride 48 and key starts at row offset zero.
The returned pair is RAX discriminator (0 found, 1 absent) and RDX logical index
(found element or insertion position). The function makes no backing writes.
Zero length returns (1,0) without reading key or backing contents.

For nonzero length, head is reduced by capacity **at most once**, then the
logical range is split at capacity. For wrapped storage the first physical row
is compared with the key. Equality immediately returns the first suffix index;
a greater pivot selects the first segment, a smaller pivot selects the suffix.
A suffix result receives the first segment length as logical-index offset.

Within a nonempty segment, base starts at zero. Each iteration takes half the
remaining size and compares the midpoint; base moves to midpoint when its key
is <= the query. Size decreases by half regardless. The final comparison gives
found at base, otherwise insertion at base + (comparison < 0). This chooses the
rightmost equal key in a segment; split-pivot equality instead chooses the first
suffix row. Duplicate fixtures document this mechanical behavior without
claiming duplicate keys are valid map state. Ordering is unsigned bytewise
lexicographic across all 20 bytes, not numeric little-endian address ordering.

All five outgoing calls use RIP-relative slot `0x64dfb50`, whose actual dynamic
relocation is R_X86_64_GLOB_DAT, symbol memcmp, addend zero. No other target
calls, vtables or static data references occur in the selected function. Runtime
libc implementation identity remains external. original.tsv retains just the
complete bounded body, not a whole-node dump.

## Implementation and comparison

probe.rs is independently authored MIT Rust from these instructions. Its
repr(C) types model the register boundary, not recovered original nominal types.
The complete function covers empty, contiguous, wrapped, found and missing
paths. It uses the platform memcmp contract; no assembly or transplanted bytes.
No new Cargo graph or top-level crate is added.

Two objects built with `--edition=2024 --crate-type=lib --emit=obj
-C opt-level=3 -C panic=abort -C codegen-units=1` are identical. Candidate length
is **628**, original length **509**: extent mismatch, raw_equal=false, no
normalization masks or aligned-byte percentage. compiler.txt preserves emitted
instructions and actual relocations. Seven candidate R_X86_64_GOTPCREL fields,
all addend -4, refer to memcmp, versus five target call sites. CFG duplication,
register allocation, call count and full body extent remain mismatched. No
relocation placement or helper identity closure is claimed. comparison.json
pins body/source hashes and exact relocation offsets.

check.rs tests 1,572,962 vectors independently against linear insertion search:
capacities 1..40, every length/head, normalized and one-wrap head inputs, all
hits and intervening/outer misses. It additionally tests duplicate selection,
empty unreadable backing/key pointers, every key byte, and unsigned boundaries
0x7f/0x80. Backing allocations are compared unchanged. Both debug and optimized
builds pass. The empty test has a valid descriptor and never dereferences null.

47 manually selected instruction facts have one-byte corruption controls with
whole-artifact hashes bypassed; each is rejected. Five altered call displacements
fail import-slot checks. Five compiled Rust mutations (stride, comparison width,
suffix index adjustment, pivot equality tag and final sign test) must fail
fixture assertions with exit 101. These are negative controls on authored code
and static records, not target execution or an exhaustive instruction proof.

## Results and remaining gaps

make doctor verify passed on the unchanged baseline: artifact/signature/import
checks and 10,599 packet manifests / 76,997 entries. Final focused replay,
manifest verification and git diff --check pass; compact output is retained in
validation.txt. No inventory/literal analysis changed, so make reproduce is not
applicable. Full suite and shared catalogue integration remain the coordinator's
responsibility.

Preconditions: readable aligned descriptor, sorted keys, live backing storage,
nonempty capacity>0 and len<=capacity, and a head reducing into range with one
subtraction; arithmetic/pointer offsets must fit. Corruption tests target the
comparator/source, not malformed-pointer execution. The original's behavior for
invalid allocations or unsorted state is not investigated. No native differential
execution, allocator/tree mutation closure, unwind closure, source integration,
whole handler or whole ELF identity is established. Next question: recover the
remaining native erase mutation and representation-demotion helpers while
retaining the now explicit search contract.
