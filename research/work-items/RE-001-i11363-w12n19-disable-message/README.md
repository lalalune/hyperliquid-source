# RE-001 #11363 / #3929: rebuilt exchange disableDex message

Component: exchange. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source HEAD: `c4a4e1d6c4bbbce36843aa1e68870424d70b705e`.
Coordinator snapshot inspected: `28db14324bba70fec04fd2692ad2adbec7958044` (`refs/remotes/coordinator/w12`).
The checkout had an unrelated untracked packet; this work preserves it and the
current branch. The four focused source inputs in `measurements.json` are
byte-identical to the coordinator snapshot. No fetch or target execution occurred.
New code is independently authored MIT; the existing Rust crate is MIT.

## Question and delta

Does the actual rebuilt `Exchange::disable_dex` constant match the message
selected by #115, including its storage identity and relocation destination?
The existing `RE-010-node115-exchange-disable` packet establishes the message,
branch and behavior. This packet does not re-credit those findings or claim a
new recovered function. Its new result is the actual crate object's and linked
method's non-text comparison, plus the target's distinct duplicate storage.
Searches of the current tree and coordinator snapshot's #11363 packets found
no existing comparison of this constant. The earlier oracle diagnostic packet
is unrelated and is not imported or replayed.

`focused-records.json` retains the precise component/seed records and prior
address leads used. No complete shared catalogue or byte registry is pinned.
Reserved `0x3eca790` and margin tiers are excluded.

## Observed bytes and storage

All addresses are unrebased ELF VAs; target file offsets equal VAs for these
rodata extents. `measurements.json` contains raw bytes, disassembly, relocation
records, source hashes and tool versions. No byte normalization masks are applied.

The selected extent is `[0x60e2d0,0x60e2fe)`, exactly the 46 UTF-8 bytes of
`all assets must be halted before disabling dex`, without a terminator.
The bounded code inspection is `[0x2c49c9a,0x2c49cec)`, an error-path fragment,
not an inferred function boundary. Three 16-byte loads at `0x2c49cb6`,
`0x2c49cc1`, and `0x2c49ccc` select offsets 30, 16 and 0. The corresponding
stores use those same offsets. Their union is exactly `[0,46)`; the repeated
bytes at offsets 30 and 31 agree. Four immediate operands independently encode
46. This is a static reconstruction of the copy operands, not target execution.

There are exactly two complete occurrences in target `.rodata`: the selected
extent and `[0x929eea,0x929f18)`. They occupy distinct, non-overlapping storage;
the selected loads do not use the second copy or its tails. The final 16- and
13-byte suffixes occur exactly inside these two copies. No separate third
suffix storage was found for these two searches. This proves duplication of
these bytes, not original allocation boundaries, historical linker policy, or
the owner of the second copy. Neither extent has incoming `.rela.dyn` addends;
the selected extent contains no dynamic relocation slots. Selected code
references are direct RIP-relative operands.

## Real offline build comparison

The replay builds the existing `src/exchange/Cargo.toml` with its real locked
path dependencies using Rust 1.95.0, `--offline --locked --release`. It does not
substitute a constant-only projection. It extracts real ELF members from the
resulting `libexchange.rlib` with GNU ar and examines their sections/relocations.

The payload occupies a complete 46-byte SHF_ALLOC `.rodata..Lanon...91` section
(flags 2, entry size 0). Its bytes equal the target extent exactly. The actual
`disable_dex` text section references its beginning through an
`R_X86_64_PC32` relocation at offset `0x278`, symbol value 0 and addend -4.

`retain.rs` retains the actual method and links with `--emit-relocs`; this
executable is never run. The linked payload occupies `[0x18c90,0x18cbe)` and
occurs once in that executable's `.rodata`. The method symbol spans
`[0x1ff40,0x201e8)`; its relocation at `0x201b8` and encoded displacement both
select `0x18c90`. Thus this build does not reproduce the target's second copy.
This is payload and selected-reference equality, not pool-layout or function
identity. In particular, the target allocates/copies an owned error message,
while the existing reconstruction returns `Message(&'static str)`; the different
ownership representation is retained as a limitation, not hidden by matching
text. No complete-function comparison is claimed.

## Reproduction and controls

Run from repository root; Python needs pyelftools and Capstone, and the local
Rust 1.95.0 toolchain and locked dependencies must be available:

```sh
python3 -B research/work-items/RE-001-i11363-w12n19-disable-message/replay.py
cargo +1.95.0 test --offline --locked --release --manifest-path src/exchange/Cargo.toml --target-dir work/w12n19/target --test stake_gate disable_
python3 -B research/work-items/RE-001-i11363-w12n19-disable-message/path-check.py
(cd research/work-items/RE-001-i11363-w12n19-disable-message && sha256sum -c MANIFEST.sha256)
```

The no-argument replay compares newly observed results with the retained JSON
and writes temporary build/results only beneath ignored `work/w12n19`.
`--capture` is explicit evidence-authoring mode. No historical git object is
needed for replay. The path check copies only this packet, the source build
closure (including manifest patches/dev dependencies), and the digest-checked
artifact into two distinct absolute roots under `work/w12n19`. It rebuilds and
replays each independently; no other research packets are used. The first
copy attempt omitted the vendor cc crate's `src/target` directory and an
explicit sibling Rust module. The second attempt also exposed a sibling
`lib.path` input in a dependency manifest. `initial-isolation-failure.log`
preserves these failures and the subsequent missing child-module result. The path check now distinguishes source directories named `target`
from crate build directories and includes explicit `#[path]` and manifest `lib.path` source module trees;
comparison assertions and controls were not relaxed.

Positive controls check exact bytes, complete copy coverage, overlap agreement,
source-method ownership, object relocations and linked encoded destinations.
All 61 byte/destination negative controls are required: 46 individual payload bit changes,
truncation, extension, two adjacent shifted extents, six target displacement
shifts, three redirects to the byte-identical second copy, and two linked
displacement shifts. Two additional controls reject a changed linked
destination and a changed method owner after metadata normalization. These are comparator controls, not malformed-target runtime
tests. The two existing focused Rust tests exercise missing halted keys,
authorization, repeated disabling, deployment-clock preservation, name errors,
overflow and the empty-universe boundary. Their target grounding is inherited
from the prior implementation packet; no new behavioral-equivalence claim is made.

Source-directory changes alter Cargo disambiguator hashes and anonymous section
hashes, and shift the linked addresses. `path-metadata-drift.json` preserves the
first failed strict raw-record comparison; payloads and relative placements
were equal. The replay retains raw per-build records but compares only the
hexadecimal disambiguators as placeholders, and expresses linked coordinates
relative to the selected constant's start. Target addresses are never changed.
All bytes, section extents/flags, method identity, relocation types/addends,
reference offsets, method size and distances from the constant remain checked.
No corruption control was removed; two controls specifically test this metadata
normalization. These rules do not establish absolute linked-layout identity.

## Replay correction for Rust archive member IDs

The original `measurements.json` and the two original isolated-build records
are unchanged. `failed-member.json` retains the separate #115 raw replay that
was rejected because its exchange member was
`exchange-22d222080f7a0bd2.exchange.242211c032fb442-cgu.01.rcgu.o`.
The previous comparator recognized only 16-digit IDs. The second ID in this
member has 15 hexadecimal digits. After the existing origin, owner and section
handling, this ID was the sole remaining difference.

The default replay pins both raw measurement files by SHA-256. Member parsing
now matches the full exchange filename, including its 16-digit Cargo ID,
15- or 16-digit Rust ID and two-digit codegen unit. Only the two IDs vary.
Codegen unit 01 and anonymous-section ordinal 91 remain required. Each fresh
archive must contain exactly one unit each from 00 to 15 under one prefix.
The selected object's full `disable_dex` section name must match the linked
function symbol including its Rust disambiguator. The linked reference must
also occur at the same method offset (+0x278) and resolve to the same payload
offset (0) as the archive relocation.

The existing 61 byte/destination and two metadata controls remain in place.
Eight additional record controls reject a different unit, crate, malformed
Cargo ID, malformed Rust ID, trailing text, changed section ordinal, changed
payload and changed addend. Two live archive controls reject a duplicate
unit and a mismatched prefix. These checks apply to the static linked
comparison and do not establish pool layout or function identity.

## Validation and limits

`checks.log` records exact commands and results. `make doctor verify` and
`make reproduce` passed. Doctor reports analysis-ready true and
exact-rebuild-ready false. The final no-argument replay, two Rust tests, two isolated path replays,
manifest check and `git diff --check` passed. `path-results.json` retains each
absolute root, raw changed fields and the common comparable-record digest.
Tool versions: rustc 1.95.0 (59807616e), GNU binutils 2.42, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33.

No shared source, generated catalogue, coverage registry or milestone gate is
changed. Remaining gaps include the second target copy's owner, full function
machine code, allocation/error ABI, helpers, complete data pool layout and
whole-ELF identity. Next bounded question: establish the second copy's code/data
consumer before attributing its duplicate storage to another exchange path.
