# RE-001 • Lock registry teardown

Issue #3906, Foundation utilities. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question was how the owner of the [lock Debug key](../RE-001-node115-lock-name/README.md)
cleans up its global state. The comparison started on `f9d4d6987ca646d31761a29381951485093f00d3`.
All addresses are link-time ELF VAs. The only new catalogue entry is the complete
1,790-byte FDE at `0x15516f0..0x1551dee`.

## Observed in the ELF

* Inside `0x5649680`, the call at `0x56498df` passes a destination at `rsp+0x108`,
  a string at `rsp+0x150` and a Location in RDX. The relocation at `0x64ab898`
  identifies `net_utils/src/rw_lock.rs`, line 110, column 14. Call slot `0x64e1078`
  resolves to `0x154c700`. The cleanup at `0x5649d81` uses the same destination
  and calls `0x15516f0` through `0x64e1088`. A second cleanup in the constructor
  at `0x154cccf` passes its local key to that slot.
* `0x154c71d` adds one to `0x64ffe58` with `lock xadd`. The code copies the
  caller's file slice and line into the key, stores the old count at +24 and
  clears byte +32. A caller at `0x15d2f53` sets that byte after construction.
  The constructor writes the same table at `0x64f0130` read by `0x1551df0`.
* In the destructor, the 56-byte name bucket contains a 32-byte key and an owned
  string. The removal path frees an allocated string through `_rjem_sdallocx`.
  It releases the first write lock at `0x1551a22` or through its slow path,
  then takes the write lock at `0x64f0160`. At `0x1551b05` the multiplier is
  112. The two key comparisons read the first 64 bytes of this second bucket.
  The code erases rows matching either endpoint, including self-edges. It also
  scans on a name miss. Neither path tests byte +32.
* Both 48-byte lazy globals have state 3 at +40, with a pointer relocation to
  `0x154d220`. Their two distinct Once tables at `0x63fdb88` and `0x63fdae8`
  share callback slots +24 and +32. The [report](comparison.json) retains
  caller instructions, linked addresses, object relocations, FDEs and CIEs.

## Reconstruction and controls

[Key allocation and endpoint removal](../../../src/node115-base/src/lock_id/registry.rs)
use the shared [key](../../../src/node115-base/src/lock_id/name.rs). Deriving equality
and hashing with the token declared first reproduced the machine comparison order.
The pinned compiler places the location first in memory. Compile-time offset and
size checks protect this Linux x86-64 assumption. A manual equality experiment
also produced 1,790 bytes but differed at 23 unmasked offsets. The previous
formatter and its nine companion FDEs still reproduce.

The [Rust harness](harness.rs) supplies the global locks, allocator, registration
and Drop context. It reuses the formatter's [locked dependencies](../RE-001-node115-lock-name/Cargo.lock)
and [license notices](../RE-001-node115-lock-name/licenses). The release build
uses rustc 1.95.0, ThinLTO, PIE, opt-level 3, one codegen unit in the probe,
and overflow checks off. The separate Drop symbol is forced out of line for measurement.

| Whole FDE | Bytes | Raw equal | Equal outside RELA | Bound fields |
| --- | ---: | ---: | ---: | ---: |
| `0x15516f0` registry teardown | 1,790 | 1,619 | 1,618/1,618 | 43 |
| `0x1543e40` Once closure | 87 | 75 | 75/75 | 3 |
| `0x154d100` Once vtable shim | 87 | 75 | 75/75 | 3 |
| `0x154d220` empty map | 33 | 25 | 25/25 | 2 |

Only the four-byte PC32 and GOTPCREL displacement fields recorded by the compiler
are masked. One byte within these fields already agrees. Each field is checked
against decoded RIP operands and linked data, callbacks or imported symbols.
The comparison checks CIE bytes and CFI programs after resolving frame pointers.
The three shared helpers receive no additional credit. Changing the edge stride
to 56 fails at +`0x418`. Redirecting the first table displacement to the second
survives masking and fails the operand check. Rust tests exercise both directions,
self-edges, keys differing in each field, file text in distinct storage, an absent
name, both flag values and counter wrap.

## Limits

The [constructor](register.bin) is 1,518 bytes against 1,547 at `0x154c700`.
The [reserve candidate](growth.bin) is 2,625 against 1,446 at `0x1559e80`.
These two compiler bodies are retained as negative results. The atomic order
`Relaxed` is sufficient to emit the observed instruction. The source-level order
remains unknown. Two locations stand in for the unexamined 48-byte edge value.
Insertion, growth, the producer of that value, transitive helper identity and
the final linked image remain open. No full-component gate changes.

## Offline replay

Use Linux x86-64 with the pinned Rust toolchain, cached Cargo packages and
Capstone (tested with 5.0.7). From the repository root run

```sh
p=research/work-items/RE-001-node115-lock-registry
python3 -B "$p/rebuild.py" work/lock-registry-rebuild
python3 -B research/work-items/RE-001-node115-lock-name/rebuild.py work/lock-registry-rebuild
RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)" cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-base/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The replay runs only the independently built test executable. The captured node
is read as data. The [offline transcript](replay.txt) includes two separate builds.
