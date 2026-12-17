# RE-011 #3918: joined human-readable precompile result

Component `evm`; sole target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust. No gate changes, networking or captured execution.
The exact source base and focused component/seed records are in `scope.json`.

## Gap and overlap

`src/evm/src/result_human.rs::append_human_result` adds the concrete scalar
human-readable result path in the existing registered EVM crate. It composes
the established envelope, hex formatter and string writer and supplies the
unsigned gas writer. It preserves existing output and supports array/map fields
and all four result variants. Existing dependency declarations suffice.

Reviewed coordinator snapshot, relevant component/seed records, existing Rust,
and result-envelope, bytes-adapter, binary-result, result-hex and result-string
packets. The previous result-simd increment was explicitly excluded even though
not present in this snapshot. Individual helper recovery and coverage are reused,
not new observations or new identity credit. This increment closes the previously
unimplemented and untested composition of those helpers. Shared alt-chain files,
registries, prior evidence, excluded addresses and generated files are untouched.

## Original evidence and result

Coordinates are original ELF virtual addresses. Replay authenticates the full
capture, resolves actual FDE extents, completely decodes each listed body and
checks every local direct branch destination. `report.json` records exact body
hashes and outbound call bytes; `observations.txt` retains only call instructions.

| Body | FDE extent | Instructions reached / decoded |
| --- | --- | --- |
| Result envelope | 0x5af5570–0x5af5af6 | 337 / 351 |
| Bytes adapter | 0x531cd60–0x531ceab | 40 / 95 |
| Gas writer | 0x57cfd20–0x57d00a5 | 240 / 240 |
| String writer | 0x57cf5d0–0x57cf85a | 162 / 173 |
| Scalar hex formatter | 0x58603e0–0x5860563 | 82 / 104 |

Replay verifies the direct envelope→gas/adapter and adapter→hex/string edges.
This is selected xref closure, not all inbound callers or whole-function behavior.
The actual seven relevant dynamic relocations are checked: memcpy GLOB_DAT and
six RELATIVE records for allocation, cleanup, feature state/initializer and
failure calls. The sixteen digit-table bytes are checked at 0x455d40. No masks
or relocated code substitutes are used. Allocator/libc bodies remain unqualified.

The composed path demonstrates that the string header uses the **expanded**
length `2*n+2`: payload lengths 14/15/16 cross fixstr, 126/127/128 cross str8,
and 32766/32767/32768 cross str16. Empty bytes still encode the string `0x`.
Gas remains an unsigned MessagePack integer. Unit variants remain bare names.
The successful native result tag is 0x8000000000000004; its other two words
retain poisoned input bytes. The temporary formatted buffer is allocated,
copied and freed exactly once per Ok case, including empty input; unit cases
never allocate that buffer. These are checked original interpreter events,
not native allocator traces from the safe Rust implementation.

## Comparison and controls

547 cases compare complete compiled-Rust output bytes and final capacity with
the joined instruction interpretation. Cases cover both field layouts, all four
variants, preserved 0/3-byte prefixes, gas boundaries through u64::MAX, expanded
string boundaries, and 38 targeted spare-capacity values. Debug and optimized
builds all match; two independent optimized rlibs have equal hashes. `selected.json`
contains compact output hashes and call traces; the complete deterministic case
record digest is in `report.json` and all rows regenerate under ignored work/.

Five compiled wrong variants are rejected: inverted field layout (523 cases),
raw bytes used as text (523), discarded destination prefix (326), little-endian
gas (373), omitted hex prefix (523). A scratch target mutation changing the string
writer's fixstr cutoff from 32 to 33 changes the joined output for 15 input bytes
and is rejected. The authentic target remains untouched and digest checked.

The existing repository interpreters drive envelope, adapter, gas and string
instructions. `scalar_oracle.py` reuses the MIT interpreter from the prior scalar
hex packet, increasing only its finite step bound from 200,000 to 2,000,000 to
reach the 65536-character boundary. Interpreters share memory except the formatter:
its actual descriptor/output is transferred across synthetic address spaces,
with its allocation pointer translated to a disjoint address. No formatter or
writer output is replaced with an expected encoding. Reserve, allocation and
memcpy remain declared primitive models; CPU feature word 1 selects scalar code.
Reserve uses max(2*capacity, length+additional, 8), with argument/space checks;
copy and cleanup validate the allocated pointer, size and destination space.
Caller-saved poisoning remains enabled. Only freshly built independent Rust runs.

## Reproduce

From repository root, offline, no arguments:

```sh
python3 -B research/work-items/RE-011-i3918-evm-rebuild-human-result/replay.py
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/evm/Cargo.toml --target-dir work/w34-human-result/cargo
rustfmt --edition 2021 --check src/evm/src/result_human.rs
git diff --check
make doctor verify > work/worker34-doctor-verify.log 2>&1
make reproduce > work/w34-human-reproduce.log 2>&1
```

Python 3.12, Capstone 5.0.7, pyelftools, rustc 1.95.0 (59807616e), Linux x86-64.
Replay builds with edition 2021, opt-level 0/3 and build-directory prefix remapping
to `/recovered`. It writes only ignored work/. `inputs.json` pins necessary source
files, not a shared registry, catalogue or crate inventory. Manifest paths are
repository-relative. The isolated second-path check copies this packet and those
source files only, plus a read-only-used hardlink of the authenticated target;
it runs from `work/w34-human-isolated` and requires identical report output.

`validation.json` records the exact checks: 111 EVM crate tests passed, plus
547 joined cases in debug and optimized probes, five rejected Rust mutants,
the rejected target mutation, identical second-path reports, formatting,
manifest checks, doctor/verify and inventory reproduction. Doctor reports
analysis readiness, but exact rebuild readiness remains false. Full suite and
catalogue checks remain the coordinator's responsibility.

## Limitations and next question

This is a successful scalar-path composition proof, not raw compiler/target byte
identity, native ABI equivalence or a complete function/component claim. No bytes
are newly credited. SIMD dispatch, lazy initialization, allocation failure,
unwinding, invalid native tags/flags, enormous slices, real allocator policy and
full integration remain outside this increment. The safe API uses Rust's own
allocation/failure policy. Remaining unreached instructions are reported without
coverage inflation. Next: validate the same concrete API with the separately
recovered accelerated formatter branch and establish native call/data placement.

Development failures were retained: initial harness assertions incorrectly
expected gas success in RAX (the gas writer stores through its output pointer),
and expected allocation RSI=1 (the scalar formatter leaves the input pointer).
Both were corrected against actual instructions; no failing checks were bypassed.
