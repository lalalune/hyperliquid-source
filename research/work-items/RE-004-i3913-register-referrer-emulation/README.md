# RE-004 #3913: interpreted vectors for register_referrer 0x3c193d0 and a Rust replay

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913),
  gap "Add interpreted vectors for `0x3c193d0`, with mutation controls and a Rust replay".
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `3eb0fae87c3e9fddfb4404f048752e72b57ff099` at packet start.
- Claim status: **observation** for the instruction bytes, FDE extents, slot relocations, Location
  records and every interpreted output below; **inference** for the names (register, modify, quota,
  bucket, remaining) taken over from [RE-010-node115-referral-code-source](../RE-010-node115-referral-code-source/README.md);
  **unresolved** items are listed under Results.
- Scope included: `0x3c193d0..0x3c1a24b` (3,707 B, 748 instructions) from entry to return in both
  modes, with the real target bodies of the two code-index binary searches `0x455c290`,
  `0x4556ea0` and `VecDeque::wrap_copy` `0x4579e10`.
- Scope excluded: the bodies of the hooked callees listed below, the referrer map's physical
  representation changes inside `0x3ccb770`, allocation failure, the two panics and unwind pads,
  and the wrapper `0x285c730`.

Coordinates are ELF virtual addresses. The FDE range is an unwind extent, not a source boundary.

## Reproduce

From the repository root, Python 3.12.3, Rust 1.95.0 (`rust-toolchain.toml`):

```sh
python3 research/work-items/RE-004-i3913-register-referrer-emulation/verify.py
cargo test --offline --locked --manifest-path src/node115-referral-code/Cargo.toml --test emulated_115
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test register_referrer_emulation
bash research/work-items/RE-004-i3913-register-referrer-emulation/mutants.sh
(cd research/work-items/RE-004-i3913-register-referrer-emulation && sha256sum -c MANIFEST.sha256)
```

`verify.py` reads the ELF only. The binary is never executed. It authenticates the digest, the
FDE of the function and of all 14 callees, the allocator and overflow-reporter slots in
`.rela.dyn`, the `memcpy`/`memmove`/`memcmp` GLOB_DAT slots, both Location records and seven
instruction byte runs. It then interprets the function with the shared interpreter
`tools/x86_115.py` (SHA-256 `9bcfa733...346a0f`, unchanged) on 213 cases, checks invariants on
every result, requires 14 single-byte code mutations to change some output of the 53 hand
cases, and requires `vectors.tsv` to equal the regenerated text (`--write` regenerates it).
Runtime is about three seconds. [offline.log](offline.log) is the recorded run.

## Evidence

### Harness

The function is entered with `rdi` = status out, `rsi` = tracker, `rdx` = 20-byte user,
`rcx`/`r8` = code bytes and length, `r9` = quota and the stack byte at entry `rsp+8` = mode.
Real target code runs for the function itself and for `0x455c290` (new-code search in the
compact index), `0x4556ea0` (old-code search) and `0x4579e10` (48-byte element `wrap_copy`).
Every other callee is a hook that checks its arguments:

| Callee | Hook |
| --- | --- |
| `0x4716f00` | `rdi` = tracker `+0xb0`, `rsi` = the user; returns the fee row or null |
| `0x37c6220` | B-tree ledger iterator; checks root, height and length in the iterator built at `rsp+0x20`; returns key in `rax`, value in `rdx` |
| `0x3ccb770` | referrer entry on tracker `+0xf8`; occupied: dword 1, compact `(deque, index)` or tree `(node, slot)` with records at `node + 0x50 * slot`; vacant: seven words |
| `0x4548960`, `0x370b790` | referrer insert (deque, tree); check the vacant words, key and 80-byte record |
| `0x3cc9c90` | code entry on tracker `+0x118`; checks the probe is an exact-capacity copy; occupied `0x8000000000000001` (the probe is dropped); compact vacant `0x8000000000000000`; tree vacant starts with the key String |
| `0x45479a0`, `0x3709200` | code insert (deque, tree); check slot, key and owner |
| `0x39023e0` | tree removal of the old key from tracker `+0x120` |
| `0x3dd33c0`, `0x3904b80` | collect of the detached root into a Vec; drain of the emptied root |
| slots | `malloc` `0x6355830`, `sdallocx` `0x635de30` (size must equal the String capacity), `memcpy`, `memmove`, `memcmp`, overflow reporter `0x4524e40` (`rdi` = 0, `rsi` = Location `l1/src/qtys/impl_ntl.rs:682:1`), panics |

The code index is laid out in real memory in both representations the function reads itself: a
`VecDeque<(String, [u8; 20])>` (48-byte elements, cap/ptr/head/len at tracker `+0x118`, with
wrapped heads) and a B-tree (tag `0x8000000000000000` at `+0x118`, root/height/len after it;
keys at node `+0x8` stride `0x18`, values at `+0x110` stride `0x14`, len at `+0x1ee`, edges at
`+0x1f0`). The function walks the B-tree itself (`0x3c1980f..0x3c198df`). The ledger is a real
`VecDeque` (56-byte elements, volume at `+8`) or the hooked tree. Each run tracks every String
buffer: at return, the set of live buffers must equal exactly the code keys and record codes of
the final state (no leak, no double free), and the user, code bytes and fee row must be unwritten.

### Observations

Interpreted: 670 of 748 instructions. The 78 not reached are the nop at `0x3c19582`, the
bounds-panic jumps `0x3c19b7d`, `0x3c1a079` and the panic/unwind tail `0x3c1a1a6..0x3c1a246`
(32), the three tree-insert continuations that run only when a tree insert returns the
compact variant (`0x3c19a4e`, `0x3c19bda`, `0x3c1a04f`; 12, which the hooks never return), the
empty-root branch `0x3c19d80` (2) and the second iterator over the root that `0x3c19c7b`
zeroed (`0x3c19dda`, `0x3c19e4c`; 29).

Status counts over 213 cases: `0x1a2` 77, `0xa9` 73, `0xa7` 34, `0xa8` 23, `0xa4` 6. The
interpreted target code shows, case by case:

- Register mode reads the fee row first. A missing row, an empty ledger (deque or tree) and a
  sum below `0xf4240` all give `0xa9` before the length test, including for 101-byte codes.
  Exactly 1,000,000 passes, also when wrapped across a deque or split over tree entries.
- The fold saturates: a carry calls the reporter slot once per overflowing add and clamps to
  `u64::MAX` (21 cases reach it).
- Both length tests compare the UTF-8 byte count with 100: 100 bytes (also 50 two-byte
  characters) pass and 101 bytes give `0xa4`.
- An existing referrer in register mode gives `0xa8`, also when the code is taken. A taken
  code with no record gives `0xa7`, also when its owner is the caller.
- Modify mode (mode byte 1 and 0xff) skips the row lookup. For an existing record it searches
  the new code itself; a different 20-byte owner gives `0xa7` with the index and record
  unchanged; an own alias or the same code passes. It then removes the record's old key (also
  when that key is absent or owned by another), inserts the new mapping, frees the old code,
  stores the new code and quota (`+0x48`), clears `+0x40` and keeps `+0x18..+0x40`.
- Removal from a compact index shifts the shorter side through `wrap_copy` (front side moves
  the head). A tree index whose length is below 32 after removal becomes a deque, even when the
  old key was absent (31 entries); 32 after removal stays a tree.
- A new record is `{code, history (0, 4, 0, 0), remaining 0, bucket 0, quota}`.

### Mutation controls

Target code: each of 14 one-byte patches changes some result of the 53 hand cases: the mode
test, both length immediates and the register length branch, the volume immediate and branch,
the carry test, the already-registered and occupied-code branches, the owner comparison, the
tree-conversion immediate, the removal-side branch, the quota displacement and the bucket
displacement.

Rust: [mutants.sh](mutants.sh) applies nine semantic edits to a copy of
`src/node115-referral-code/lib.rs` (threshold, length, bucket reset, old-code removal, quota
write, owner test, saturating fold, already-registered gate, own-code-without-record). The
replay rejects all nine ([offline.log](offline.log)).

## Implementation and comparison

[vectors.tsv](vectors.tsv) holds each case's input state, the interpreted status and the final
referrer records and code index read back from emulator memory.
[`src/node115-referral-code/tests/emulated_115.rs`](../../../src/node115-referral-code/tests/emulated_115.rs)
replays all 213 through `node115_referral_code::apply` and compares the status, every referrer
(code, remaining, bucket, quota) and the whole code index. All 213 agree. No implementation
change was needed. This is a behavior comparison only: no byte-window, compiled identity or
gate claim.

### Fees lifecycle model

[`src/node115-fees/tests/register_referrer_emulation.rs`](../../../src/node115-fees/tests/register_referrer_emulation.rs)
replays the same vectors through `FeeLifecycleTracker` in `src/node115-fees/src/lifecycle.rs`.
That tracker keys one `ReferrerBucketState` by its code. Offsets are mapped from `set_referrer`
`0x3c17a8e..0x3c17aeb`: `+0x38` is `remaining_in_bucket`, `+0x40` is `last_bucket` and `+0x48`
is `custom_bucket_limit`. So it can represent only cases where each record's code maps to that
record's user in the index, both before and after. 65 of the 213 cases qualify, and the other
148 are counted and skipped. The 65 include every status and modify replacements.

Before this change, `create_referral_code(user, code, is_admin)` diverged on 24 of the 65
cases ([lifecycle-before.log](lifecycle-before.log)). It had no quota argument: every new record
got limit 0 where the target stores `r9`. In modify mode it also inserted a fresh record under
the new code and left the old one in place. The target instead moves the record, keeps
remaining and history, resets the bucket and stores the quota.

The new `FeeLifecycleTracker::register_referrer(user, code, quota, modify)` implements the
interpreted semantics. `create_referral_code` now calls it with quota 0, which is the wrapper's
registration value from RE-010. All 65 representable cases agree, and the other
`node115-fees` tests still pass.

## Results and limitations

- Met: interpreted vectors for `0x3c193d0` in both modes and both index representations,
  14 target mutation controls, a Rust replay with 9 Rust mutation controls.
- Hook-modeled, not interpreted: map lookups and insertions (`0x3ccb770`, `0x3cc9c90` and the
  four inserts), tree removal and collection, the ledger tree iterator and the user-row lookup.
  Their results follow the layouts the function reads, but their own bodies are not checked
  here. In particular, a referrer or code insert that changes representation inside those
  callees, and the 64-entry compact-to-tree conversion that the earlier packet observed in the
  entry path, are not reproduced.
- The history words are opaque sentinels checked for preservation; the Rust replay leaves
  `history` empty.
- `FeeLifecycleTracker` cannot represent a code index that disagrees with the records (148
  cases skipped there; all 213 are replayed by `node115-referral-code`).
- No gate changes.

Next question: interpret the hooked entry callees `0x3ccb770` and `0x3cc9c90` on real compact
and tree layouts, including the 64-entry conversion, so the representation after an insert is
target-derived rather than hook-chosen.
