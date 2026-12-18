# RE-012 #3927 | Standalone snapshot builder and LockLatch cleanup

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 53e331988e with this submission's pool probe, using
the [pool model](../RE-012-node115-greeting-pool-59ea8a0/view.rs) unchanged.
Node-runtime allocation. Count one vendored-crates and one rust-core
dependency window. No first-party byte credit or gate change. Static only.

## Evidence

All coordinates are linked ELF VAs with exclusive ends. Each interval has
exactly one overlapping FDE. [census.json](census.json) retains target
hashes, frame records, raw comparison offsets, object bodies and relocations.

| Range | FDE | LSDA | Direct call sites | Raw equal | Equal outside fields |
| --- | --- | --- | --- | --- | --- |
| 0x5444fa0..0x5445292 | 0x13500d8 | 0x3a8ba0 | 0x56691a9, 0x566163b | 665/754 | 658/658 |
| 0x4f2f520..0x4f2f623 | 0x130c9e0 | 0x383eb4 | 0x4f0d695 | 239/259 | 239/239 |

Both [SpinLatch](../RE-012-node115-greeting-spin-5669160/) and
[LockLatch](../RE-012-node115-greeting-lock-56615f0/) execution call
the first range. As in the [inline path](../RE-012-node115-greeting-worker-59ebeb0/),
rsi+0x450 in this standalone entry locates the input pointer. The code
calls 0x4e48ee0, copies three 0x810-byte regions into a 0x1830-byte
allocation and constructs a 0xb0-byte allocation. The two leading ones,
lock decrement at 0x544521e and indirect release via 0x64e5be0 support
Arc ownership. The failure edge for the second allocation has a different
drop boundary from the inline path. At 0x5445245 the argument is rsp+0x68,
including both counts. The following call reaches 0x5640ee0. The inline
path instead uses rsp+0x78 and 0x5a50710. The compiled standalone
closure's callee is drop_in_place of ArcInner. This supports a type
interpretation for the existing node115-nr-w12-5640ee0 window. Its body
in this build is 279 bytes versus 167 in the node. No new helper credit.

At 0x4f0d690 the LocalKey landing pad passes rsp+8 to the second range.
The word at +0x18 selects cleanup. With H = 1 << 63, H+1 skips release,
values through H take the Arc path and H+2 takes the dynamic path.
After the decrement of the count pointed to at +0x10 the code reloads
+0x18, skips H and zero, and otherwise frees the pointer at +0x20.
The dynamic path uses +0x20 and +0x28 as a data pointer and vtable,
calls slot zero if present and uses size and alignment at +8 and +16.
The two unwind paths repeat the corresponding allocation cleanup.
This is consistent with dropping a Rayon StackJob containing a snapshot
or boxed panic. Concrete panic types and possible vtables are unresolved.

## Implementation and comparison

[build.sh](build.sh) adds an independent use of snapshot destruction to
the existing rayon-core 1.12.1 and tikv-jemallocator probe. Four codegen
units and release of Vec<Snapshot> reproduce the builder. Eight units
and release of a single Snapshot reproduce the cold destructor. These
are separate reproduction settings. Neither the extra job nor the exact
codegen settings are attributed to the node. The original single job
gives a same-size builder with 258 unequal bytes outside fields. Keeping
four units and switching to a scalar release gives a 241-byte destructor.
Swapping the selected builds fails for both functions. In the eight-unit
build even the SpinLatch destructor has length 259 with equivalent CFI
and LSDA. Its nine unmasked differences at offsets 18, 59, 69, 79, 93,
110, 114, 187 and 201 reject substitution. No credit for this alternative.

Two full STT_FUNC exports per selection agree. [bodies.bin](bodies.bin)
concatenates the selected objects' function bytes in table order.
Zero raw-equal functions, two relocation-qualified, zero unmatched among
these two selections. [census.py](census.py) masks only 24 and 5 actual
four-byte PC32, PLT32 or GOTPCREL operands and checks all destinations.
The mode cell has addend +20 at offsets 410 and 596 for the +24 field.
All other addends are -4. The check follows six GOT slots, the memcpy
import, mode initializer, Once vtable and once.rs:219:20 Location. It
compares CFI outside CIE, code and LSDA pointers, checks personality
slot 0x64efa28 and compares all 60 and 20 LSDA bytes. [offline.log](offline.log)
records rejection of one low-bit flip at every byte and two lengths per
function. There is no proof of integrated linking, complete exception
metadata, scheduler behavior or concrete state types. The probe's encode function
stands in for the [blocking dispatcher](../RE-001-node115-foundation-blocking/)
at 0x4e48ee0. At 0x5444ff6 ECX receives 1. That dispatcher tests the
full register, so passing true here models only this call, with no claim
that its argument is a bool. The [state reader analysis](../RE-008-node115-panic-window-readers/)
traces the encoder downstream at 0x5480950. Next compare the aggregate
result across that call chain and both snapshot consumers. Mode
initialization is also opaque in the probe.

## Reproduce

From the checkout root with cached locked dependencies and fresh output
paths. The probe uses Rust 1.95.0, opt-level 3, checked overflow, PIC and
ThinLTO with linker=true. No captured program or probe executable runs.
Add --write to the first census invocation to regenerate the exports.

```sh
d=research/work-items/RE-012-node115-greeting-install-5444fa0
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
CARGO_TARGET_DIR="$PWD/work/ray12" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-002-node115-deps-wave-join-owners/Cargo.toml -p rayon-core
for i in builderA cleanupA builderB cleanupB single scalar; do
    bash "$d/build.sh" "work/ix16$i" "${i%[AB]}"
done
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
nm -SC work/ix16builderA/driver.probe.*.o | grep 'ArcInner<probe::Live'
python3 -B "$d/census.py" --builds work/ix16{builderA,cleanupA,builderB,cleanupB,single,scalar}
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_abci_snapshot_handoff115 tests.test_abci_greeting_115 tests.test_greeting_deadline_115 tests.test_node115_rejection_greeting_continuation
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
