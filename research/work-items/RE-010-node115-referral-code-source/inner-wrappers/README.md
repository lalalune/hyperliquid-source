# RE-010 #3924 · RegisterReferrer inner dispatch and missing-user precedence

Component action-dispatch on Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f5b3959b19170f1623ad8758a27db177d17b4117. The parent packet covers
logical registration and one wrapper. Here we compare both complete inner
wrappers and follow the zero-mode argument into the volume lookup.
Replay reuses the pinned MIT comparator from 798b48c8a2472b3b2fdb26b7f52db04590c772ab.

## Evidence

Linked ELF VAs, ends exclusive. Signed index-15 words at 0x60a39c and
0x927b44 select arms 0x2bdc1be and 0x55fa0ba. Each copies a 20-byte
user and advances the action pointer by 8. Calls at arm +35 enter
0x285c730..0x285c7dd and 0x5342cd0..0x5342d7d (full .text FDEs
through the second return). See offline.log for the original bytes.

* The unsigned comparison at +15 reads the code length loaded from +16.
  At 101 bytes the wrapper stores word 0x158 and the header pointer and
  returns tag 15 without consulting the user. At 100 bytes it passes the
  borrowed text to the writer with state +0x7d8, zero R9 and a zero stack
  dword. Both +65 calls use slot 0x64e6a38, RELATIVE addend 0x3c193d0.
* The writer saves six registers and allocates 0x1f8 bytes. Including the
  return address, the caller's stack argument is now at +0x230. Its low
  byte selects 0x3c19460. The user lookup at 0x3c1946e calls 0x4716f00
  on state +0xb0. Null takes 0x3c19623, writing 0xa9 to the result.
  The wrappers forward this 112-byte error with tag 15. Only 0x1a2
  selects tag 14. Thus a missing user with a 101-byte code gets 0x158
  while the same miss with a 100-byte code gets 0xa9.
* Registration and configured quota are inferred names following the parent.
  Only the low mode byte is established by this writer branch.

## Reproduce

Linux x86-64, Python 3.12.3, rustc 1.95.0 (59807616e, LLVM 22.1.2).
From repository root, using rustc --edition=2021 --crate-type=lib
--emit=obj -O -Coverflow-checks=yes nested.rs in fresh work directories.

```sh
p=research/work-items/RE-010-node115-referral-code-source/inner-wrappers
mkdir -p work
python3 -B "$p/replay.py" > work/register-inner.log && cmp work/register-inner.log "$p/offline.log"
cargo test --offline --locked --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c "$p/MANIFEST.sha256"
```

## Implementation and comparison

Change types: non-ui
Test results: two identical builds, all four parent contract tests passed.
Proof of change: plain >= 101 produced 167/173 matching bytes per body.
Capping length at 101 removes the two differences at offsets 18 and 19.
Runtime logs: offline.log retains earlier and final bytes, both target
bodies and writer excerpts. All 348 mutations rejected (bit zero at every
byte including the displacement, plus a changed writer addend per body).

Controller proposal for records.json entries 0 and 1: first-party clean-room
rebuild, rebuilt.hex at decoded offset 0, relocation pointers [0,"relocations"]
and [1,"relocations"]. Per body 169/173 raw equal. Only GOTPCREL +67..71
(addend -4) is masked and its destination checked separately. Two normalized
only, zero raw equal, zero unmatched. No gate requested.

Compile-only Rust projection with inferred layout constraints. The opaque
writer and restricted error enum preclude runtime use. No target execution,
writer byte identity, complete unwind comparison, authorization or downstream
serialization claim. Next compare the 0x4716f00 lookup and its equality paths.
