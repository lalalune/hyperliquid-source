# RE-006 #3915 · Slot removal inside cancel_spot

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 3a2ab957b183a2955a8848616ff36a956d078d9c. Replay inputs unchanged
at 8bf9867cbffe32a5f335b85e251438a00fc1a71a. Can the full finalizer expose
both slot calls while retaining the two vacant-owner insertions?

## Evidence

[Offline log](offline.log) includes both sides of the dispatch, bytes and
symbol references. ELF VA 0x23ce383 calls 0x23d0600. The FDE at file offset
0x1107718 covers [0x23d0600, 0x23d278a). The target has 1,709 instructions
and 88 calls in 8,586 bytes. Rust offsets are relative to the complete
unlinked cancel_spot symbol. The following steps are cumulative.

| Stage and single change | Bytes | Calls | Slot calls | Raw equal / overlap |
| --- | ---: | ---: | --- | --- |
| 0 · prior explicit owner match | 8547 | 85 | swap_remove | 536 / 8547 |
| 1 · borrow User in detach_family | 8551 | 85 | swap_remove | 713 / 8551 |
| 2 · take the value from swap_remove_entry | 8567 | 85 | public swap_remove_full | 679 / 8567 |
| 3 · inline public swap_remove_full | 8598 | 86 | core pop and swap_remove_full | 536 / 8586 |

In stage 3 the empty map and singleton key mismatch branch to +0x154c
(target 0x23d19d2), which clears EAX. A matching singleton takes +0x73d
(target 0x23d1506 → 0x26f6010). Larger maps multiply the OID by
0xf1357aea2e62a9c5, rotate left 20 bits and call at +0x879
(target 0x23d1673 → 0x26f5d10). Both result tags must equal one.
Relative to the output pointer in RDI, the slot loads use +16 and +24
respectively. Both successes reach the clients field at book +0x38.
The two PLT32 symbols support these roles alongside the
[pop evidence](../RE-006-slot-map-4e37a10/README.md) and
[core window](../../byte-windows/dep-vendored-crates-01.json).
The replay rejects a flipped singleton branch, redirected pop and altered
payload displacement. It checks both owner lookups and the six branches
around insert_entry and insert_mut in every stage.

## Reproduce

From repository root on macOS arm64 with Python 3.12.14, Capstone 5.0.7,
pyelftools 0.33 and installed rustc 1.95.0 with x86_64-unknown-linux-gnu std.

```sh
set -eo pipefail
p=research/work-items/RE-006-i3915-compiled-23d0600-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -I -B "$p/replay.py" | diff -u "$p/offline.log" -
```

[Replay](replay.py) adapts the MIT m-orderbook-b experiment. [owner.rs](owner.rs)
recreates its baseline in the [unlinks projection](../RE-006-i3915-unlinks/lib.rs).
[slot.rs](slot.rs) selects the same usize and discards the removed u64 key.
The borrowed 20-byte user is copied at each existing by-value use. Changes
apply only in scratch to the shared generic source. Only spot is measured.
The registered 8,500-byte experiment remains untouched.

The replay hashes 56 inputs including the unlinks Cargo.lock. It builds
equivalent 1.0.2, hashbrown 0.15.2 and indexmap 2.10.0 from the repository,
retaining the three prior inline(never) hints on IndexMapCore. Stage 3
adds inline(always) only on the public method in the temporary map.rs.
Rust uses -O, checked overflow, PIE, eight finalizer codegen units, LLVM
inline threshold 150, cold call threshold 900 and import limit 1500.
No Cargo resolution, linking or node execution.

## Limits

Raw comparison starts at offset zero. Only four bytes per object RELA
are excluded in the separate masked counts. No alignment, displacement
placement or padding. Across the 7,317 offsets present and unmasked in
all four builds, equal bytes total 423, 605, 585 and 436 in stage order.
Stage 1 retains more coincident bytes. Stage 3 has the smallest absolute length and call-count
gaps and exposes the dispatch. The extra call is a net count change.
The emitted helpers measure 271 and 610 bytes versus 452 and 768.
The inferred source types and inline policy remain unproven. Other calls,
allocator, data, vtables, unwinding, relocation closure, runtime behavior
and whole ELF remain open. One function assessed, zero raw matches,
zero normalized-only matches, one unmatched. Identity remains false.
No gate or registry change. Next compare the two helper prologues and
their out-of-line allocation paths with the registered specializations.
