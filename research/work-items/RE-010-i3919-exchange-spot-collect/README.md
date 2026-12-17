# RE-010 · #3919 · Spot order notional collection

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `06871e5b86`. Four complete .eh_frame ranges, all dependencies.
All addresses below are ELF virtual addresses.

## Evidence

Change types: non-ui

Proof of change: The [exchange inventory](../RE-010-node115-exchange-mapped-inventory/inventory.tsv)
has a bracketed 250-byte gap at 0x50f90b0. It is the Rust core adapter
that collects spot order notionals into a fallible vector. The two
[spot order paths](../RE-010-node115-exchange-spot-orders/verify.py)
identify the following chains. Both consumers compare the returned u16
against 0x1a2. The two collectors each use their own fold twice.

| Book vector | Outer call | rust-core try_process | rust-alloc SpecFromIter | Existing Map fold |
| --- | --- | --- | --- | --- |
| +0x3ad8 | 0x5930538 | 0x50f9bc0 | 0x5b7db70 | 0x5440250 |
| +0x4648 | 0x5932c98 | 0x50f90b0 | 0x5b8b400 | 0x543fb50 |

Each 250-byte adapter matches 231 bytes raw and 230/230 outside five
relocations. Each 402-byte vector builder matches 378 bytes raw and 374/374
outside seven relocations. The four windows were unregistered at the base.
No first-party credit or change to the whole-component denominator.

[collect.rs](collect.rs) instantiates the 72-byte request projection and
two state layouts using the [wave 20 error model](../RE-004-node115-wave20-fp-l1-census/harness/l1/src/err.rs)
and the [prior allocator shim](../RE-010-i3919-exchange-l1map-try-collect/probe/base/src/lib.rs).
The order calculation follows the [earlier fold reconstruction](../RE-004-node115-wave20-fp-l1-census/harness/l1/src/notional.rs).
The compiler sees a concrete iterator over requests with a borrowed state.
Fixture accessors supply bid, ask and wire ID. Their implementations,
the surrounding callers, error drop internals and the folds are unclaimed.
Tests use the host allocator. The release build leaves allocator imports
unresolved and examines only the post-ThinLTO object files.

The verifier follows exact Rust symbol edges from each adapter to its
collector and fold. It distinguishes the layouts by both pointer and length
loads in the source and target folds before comparing either parent.
[bindings.json](bindings.json) retains target bytes, all 24 four-byte
RELA fields, symbols, destinations and raw difference offsets.
[rebuilt.hex](rebuilt.hex) contains only unplaced object bytes. Each
direct call resolves to the specified FDE start or the _Unwind_Resume
PLT stub whose jump is checked through the JUMP_SLOT at 0x64ee178.
Each indirect call uses its specified .got entry with an exact RELATIVE
destination. The allocator calls and panic paths have separate bindings.
The raw symbols in the archive come from the original build directory.
Cargo path identities change the trailing Rust hash and LLVM suffix. Only
the cross-check against the saved JSON ignores those suffixes. Within and
between the two fresh builds symbol checks use the full names, including
the hashes. No bytes or target addresses receive this adjustment.

Test results: Two fresh Rust 1.95.0 offline builds agree. The verifier
rejected 1,304 one-byte mutations, 24 symbol substitutions and six calls
redirected to the other layout. Both Rust tests passed including empty
input, first error, missing side, overflow and strict cap checks.
The overlap check was clean before and after registration.

Runtime logs: [offline.log](offline.log) records the static comparison.
From the repository root on Linux x86-64 with pyelftools installed, run

```sh
q=research/work-items/RE-010-i3919-exchange-spot-collect
python3 "$q/verify.py" | diff -u "$q/offline.log" -
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path "$q/Cargo.toml" --target-dir work/collect-tests
python3 tools/byte_window_overlaps.py
```

No captured execution. The next open question is which additional calls
from the two outer spot paths are attributable to exchange.
