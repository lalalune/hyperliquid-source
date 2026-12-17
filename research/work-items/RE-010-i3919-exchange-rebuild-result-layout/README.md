# RE-010 #3919: funding result layout through the serial collector

Component: exchange. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d` on `codex/verified-round5-20`.
Latest precommit overlap fetch: `ae3bb706c`; prior branches remain preserved.
New source is independently authored MIT Rust; no target execution/emulation.
No gate, whole-function identity, ownership-transfer or whole-ELF claim.

## Gap and overlap

The existing owned settlement implements arithmetic and state mutation, but
explicitly excludes native result ABI. This change supplies its missing typed
record/result/collector boundary. `recovery.rs` defines independently authored `repr(C)` records and exports
borrowing views of their owned vector and summary. Its conversion from the
existing logical settlement may allocate a new vector; no native allocation
history is claimed. View construction itself does not allocate, relinquish
ownership or read native memory.

Prior worker commits `f7c2a2df3` (compact rate lookup) and `8c966af70`
(position iterator construction) were inspected through `git log --all` and
`git show`; neither is repeated. The latter explicitly left this result boundary
open. Current main's `serial-transfer`, `serial-collection`, `record-unwind`
and `RE-006-node115-funding-user-source` provide prior caller/semantic evidence,
credited unchanged. Existing serial-collection already observes 104-byte copies;
this packet does not claim discovery of that stride. New work is the complete
Rust layout boundary, active-field contract and compiler/lifetime checks.
The exchange catalogue lists this crate; seed-candidates has no inferred seeds.

## Original observations

All coordinates are ELF VAs; selected text file offsets equal VA minus 0x1000.
Replay parses actual .eh_frame records: caller `0x3914040..0x3914414` and
settlement `0x4205370..0x4205dde`. These are unwind extents, not proof of all
component function boundaries. The 95 retained instructions are selected slices
inside those extents, not a complete CFG or whole-body dump. Each retains original
bytes and trimmed Capstone text in `observations.tsv`.

The record writer `0x42057e6..0x420584c` multiplies the record index by 72.
Its fields are asset +0, payment +8, size +16, binary64 rate +24, signed notional
+32, 20-byte user +40, date word +60, seconds +64 and nanos +68. Timestamp
loads at `0x420549b..0x42054db` bind the three words to the incoming timestamp;
no calendar validation or timestamp conversion occurs. `Record` is 72 bytes,
8-aligned, and `Timestamp` is 12 bytes, 4-aligned, without internal padding.

Return stores at `0x4205c5b..0x4205c9c` establish this 80-byte object:

| Offset | Field |
| --- | --- |
| 0, 8, 16 | Vec capacity, record pointer, length |
| 24 | signed total payment |
| 32 | largest-present u64 tag |
| 40, 48, 56 | largest asset, unsigned absolute notional, 20-byte user |
| 76..80 | padding, unspecified |

At `0x4205c4a` the empty edge zeros tag and total; the nonempty edge sets tag 1.
The target still copies inactive payload words on the empty path. They have no
value contract. Our adapter initializes inactive fields to zero, without
claiming equality for them. Zero-capacity record storage has aligned dangling
pointer 8, matching initialization at `0x4205389..0x42053a4`; an empty reserved
Vec can have nonzero capacity and a real pointer.

At `0x391419a`, the caller supplies result storage at stack +0xc0 to the direct
call of `0x4205370`. It reads tag at stack +0xe0 and skips only tag **2**, not
empty tag 0. No selected helper return produces 2; its nominal enum meaning is
unresolved. The mapper prepends the account's 20-byte address, pads to +24,
and copies the result fields into a 104-byte row (`0x391423d..0x391429c`).
Outer address and embedded largest-user address are independent fields.
A tag-1 result has 76 initialized value bytes, while its collector row has 96;
for tag 0 those counts are 40 and 60. Padding and inactive payloads are excluded.

## Implementation, comparison and controls

`recovery.rs` implements `native_view` and `native_account_view`; its
`Vec<Record>` remains owned by the recovered `Settlement`. The packet compiles
against the existing crate using rustc, without a new Cargo manifest.
A lifetime marker prevents safe use of the complete view after its owner dies.
The views are read-only descriptions, **not** native owning values or inputs
for a captured destructor. Native allocation capacity/history, move/deallocation
protocol, unwind behavior and the caller's tag-2 origin remain unrecovered.

`check.rs` checks every record, timestamp and result field offset, alignment,
aggregate size, pointer/capacity/length preservation, empty versus reserved
storage, largest presence, NaN bits and distinct outer addresses. Its 36 owned
settlement cases use zero, negative zero, finite and nonfinite rates, and up to
128 positions. Existing arithmetic fixtures remain separate regression coverage.
Six target operand corruptions fail semantic checks with digest/byte checks
bypassed. Three source corruptions (tag, embedded user and header field order)
compile but fail owned checks. A compile-fail lifetime check requires E0505.

`probe.rs` exports the new adapter for compiler inspection. Two sequential
rustc 1.95.0 builds (`--edition=2021 -O`, library then consumer object) produce
the same complete 106-byte body, SHA-256
`643cbfdc021265dfb29a6353d362a96e54ec2bb7ff9dfb4228df31cb13764596`.
`compiler.hex` retains unmodified compiler bytes. Its symbol has zero calls,
zero relocations, no vtable or external data references; no masks are used.
No standalone target FDE corresponds to this borrowing adapter, so these are
reproducibility and layout results, not new raw-equal target bytes. The original
producer/caller slices contain no dynamic relocation; the direct call is checked
against its decoded target. Helper/allocator and whole-function identity remain
open. `report.json` retains exact FDE records and check counts.

## Replay and verification

From repository root, with installed rustc 1.95.0, Python, Capstone and pyelftools
(exact versions in `tools.txt`):

```sh
python3 research/work-items/RE-010-i3919-exchange-rebuild-result-layout/replay.py
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/node115-funding-settlement-user/Cargo.toml --target-dir work/worker20-result-build
CARGO_BUILD_JOBS=2 cargo test --offline --locked --release --manifest-path src/node115-funding-settlement-user/Cargo.toml --target-dir work/worker20-result-build
cargo fmt --check --manifest-path src/node115-funding-settlement-user/Cargo.toml
CARGO_BUILD_JOBS=2 cargo clippy --offline --locked --all-targets --manifest-path src/node115-funding-settlement-user/Cargo.toml --target-dir work/worker20-result-build -- -D warnings
make doctor > work/worker20-final-doctor.log 2>&1
make verify > work/worker20-final-verify.log 2>&1
```

Replay writes only ignored `work/` files, checks retained output, and requires
no arguments/network. `offline.log` retains its successful output. Both fresh
source builds and all mutation controls pass. Six existing crate tests pass in
debug and release, including the 7,000-case arithmetic fixture. Formatting and
clippy passed for the initial crate edit; the restored pinned source is rebuilt
by the final replay and both final Cargo test profiles. Full suite/catalogue are coordinator-owned. No inventory/literal
interpretation was changed, so `make reproduce` is not required.

Next establish the owning 104-byte collector row's destruction and move contract
in Rust; the borrowed adapter deliberately cannot close that ownership gap.

## Validation blocker and resolution

The first attempt placed the layout in the existing crate. `make verify` failed
with `verify_packets: Packet file digest mismatch:
src/node115-funding-settlement-user/lib.rs`. Existing evidence pins that source.
The file was restored byte-for-byte from HEAD, and all new recovery code was
moved into this packet. No previous evidence, manifests or source pins changed.
An initial mutation-test rebuild missed an explicit `--extern` for the logical
crate (E0432/E0433); the replay now supplies it and reruns all controls.
The six exchange `funding_settlement` regression tests also pass offline.

Final `make doctor verify` exited 0 after isolation: 9,952 packet manifests
and 72,242 entries verified. Logs: `work/worker20-isolated-doctor-verify.log`.
The subsequently added tool-version file is checked by the packet manifest.
