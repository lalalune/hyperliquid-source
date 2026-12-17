# RE-012 #3911 | What happens to the TCP chunk timer on cleanup?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c02c69bc6633cfebdbb6692293f5c07b6cfbb31e. Independent implementation
in src/node115-owned-frame-send/lib.rs with tests/cancel.rs. Cargo.lock unchanged.

## Reproduce

From repository root run bash research/work-items/RE-012-node115-owned-frame-send/chunk-cancel/run.sh
with Rust 1.95.0, GNU readelf and Python Capstone. Versions and hashes in
tests.log and static.log. Static ELF and synthetic Rust tests only.
before.log excerpts cargo +1.95.0 test --offline --locked --manifest-path src/node115-owned-frame-send/Cargo.toml --test cancel
after adding the fixture on base. Rearming existed but the linked cleanup
operation was missing.

## Evidence

Original ELF VAs, text offset VA minus 4096. static.log verifies both
calls at 0x5ab690d and 0x5a47750, the release FDE and RELATIVE relocation
at 0x64dfe40 to the complete 468-byte timer destructor. See chunk-timer-owner
and RE-001-shared-release-52490-115 for surrounding ownership. Tag two
skips this path. For an initialized live entry, 0x5ceb030 forks to pending
unlink on registration minus one, otherwise 0x5ceb06e calls the wheel
helper also used by live-rearm. After unlink the zero status at +72,
all ones at +40 and OR of two at +64 match the existing fire operation.
Only prior zero takes the handle, clears its slot and resets the word.
The non-null dispatch at 0x5ceb0ff uses +24 before unlock at 0x5ceb106.
We infer Waker drop from the registrar packet's slot mapping.

## Comparison and limits

cancel_timer accepts the selected driver's tracked entry. Each fixture
checks absence on a second cancel and subsequent driver processing.
cancelrow gives pending, prior word, handle present, registration, state,
status, final word, retained handle and drop score (one under lock, ten
outside). A wake panics. Busy cases check later release separately.
32/32 rows across debug and release agree. Six changed operands or branches
reduce agreement, including replacing drop with wake. 54 tests per profile
and strict Clippy passed. make verify passed. make catalogue-check failed
on stale shared README.md. No generated file changes.

This covers linked entries and normal lock acquisition. No claim for native
ABI, panic cleanup, scheduler selection, concrete indirect callback identity
or concurrent cancellation. No masks, new placement or gate. The dependency
window starting 0x5ceafd0 is already registered. Next connect the outer
cleanup tag and optional trailing callback to owned sender teardown.
