# RE-010 · #3919 · Outcome handler allocation and cleanup

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f1544de1823a87c72ff29d1e5b50d83bf30bb28a. Addresses are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The [function owner table](../RE-001-node115-function-owners/README.md)
marks both unregistered callees as exchange leads by caller. Two clean
Rust 1.95.0 ThinLTO builds identify dependency implementations. These
windows add 102 compared dependency bytes and zero first-party bytes.

| FDE | Role | Raw equal | Outside GOTPCREL |
|---|---|---|---|
| 0x5ab74d0 | rust-alloc, allocate or report failure | 25/31 | 23/23 |
| 0x5b259d0 | rust-core, drop_in_place | 65/71 | 63/63 |

The 6145-byte callers 0x5af2180 and 0x5af3990 each reference
impl_outcome.rs 355:50 twice via Location 0x64aa4e8. Each passes
16 and 32 bytes to the first helper and a pointer at rsp+0x100 to the
second. The allocation path calls _rjem_malloc via 0x64df480 and passes
alignment 8 and the original size to handle_alloc_error via 0x64df490
on null. The cleanup compares the initial dword unsigned with 1. For
tags 0 and 1 it frees a nonzero capacity at +0x48 using the pointer at
+0x50. All tags then check capacity +0x78 and pointer +0x80. Both
deallocations pass capacity times 16 and zero flags via 0x64df4a0.

[outcome.rs](outcome.rs) uses an inferred layout with two owning
variants and one empty variant. The tag count, element type, intervening
fields and which allocation feeds which buffer are unresolved. The
allocator uses the existing MIT [forwarder](../RE-010-i3919-exchange-begin-block-drops-wave2/probe/base/src/lib.rs).
Its imports are unresolved in the comparison build. The host tests use
the system allocator. The allocation probe requires size at least 8
and a valid 8-aligned layout. Both observed sizes qualify.

Test results: The comparison uses the unlinked .rcgu.o sections from
two fresh builds. Only the four emitted four-byte GOTPCREL fields are
excluded from the fixed-byte metric. Every field is zero in the object.
The verifier checks the actual symbol, slot, RELATIVE addend and exact
callee FDE. All 102 target byte changes, four symbol substitutions, four
slot redirects and 12 caller mutations fail. Both Rust tests pass.
The registry overlap checker printed nothing before and after registration.

Runtime logs: [offline.log](offline.log) records the six sites and
results. [bindings.json](bindings.json) and [rebuilt.hex](rebuilt.hex)
retain the target and object bytes. Neither caller is claimed. No
captured program was run. The whole-component denominator remains open.

```sh
p=research/work-items/RE-010-i3919-exchange-outcome-buffers
python3 "$p/verify.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/od/tests
python3 tools/byte_window_overlaps.py
```
