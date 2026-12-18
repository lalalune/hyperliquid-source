# RE-001 #3906 · Validator vote tracker MessagePack map arm

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ba7c4626f7. Does the type used by the [three sequence
visitors](../RE-001-node115-vote-tracker-map-28023d0/) also explain
the separate map arm at 0x27c65a0?

## Observations

ELF VAs. The enclosing reader at 0x1b8fc60 references the
ValidatorL1VoteTracker descriptor at 0x5caf54, including the at2
field. Its call at 0x1b90268 leads to 0x19e68f0. At 0x19e6a25
the map arm enters the full FDE [0x27c65a0, 0x27c6b3d).
The reservation bound at 0x27c65ba is 3,449 rows, floor of 1 MiB
divided by 304. Zero skips allocation. At 0x27c6676 and 0x27c667b
the lengths are 21 and seven. The first describes ValidatorL1VoteAction
at 0x5ffc5b. The second counts the name table at 0x64400b8.
The [checker](census.py) compares all seven source ELF relocations
and target RELATIVE addends to the single-byte names D Q C P G O E
in order.

The key and value calls are 0x27c669a to 0x17b3da0 and 0x27c66f9
to 0x1c23560. The builder call at 0x27c690a reaches 0x2dacaf0.
On cleanup the call at 0x27c6a0f drops the key. Instructions at
0x27c6a14 and 0x27c6a1b select the value at +176 and next row at
+304. The call at 0x27c6a22 drops the value. A duplicate selects
the 13 bytes at 0x5f7454 and calls 0x18bdb30. The [log](offline.log)
records call bytes, source symbols, destinations and the two builds.

## Implementation and comparison

The [probe](../RE-001-node115-vote-tracker-map-28023d0/src/lib.rs)
uses the existing [action and tracker model](../RE-008-alt-state-type-decoders/harness/state/l/src/votes.rs)
and [map visitor](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs).
This supports the ValidatorL1VoteAction to ActionTracker attribution.
Full payload semantics, aliases and the key ordering remain inferred.
The probe keeps visit_map out of line. Two builds with the same locked
dependency rlibs agree on all six post-ThinLTO probe objects
and the state object containing vector growth.

The MessagePack comparison is 1,326/1,437 raw and 1,325/1,325 outside
28 PC32, PLT32 or GOTPCREL fields of four bytes with addend -4.
CFI instructions and all 112 LSDA bytes agree. Only this FDE passes
the mask among same-length bodies. The comparator also pins all
destinations, local GOT pointees and memcpy and _Unwind_Resume imports.
A redirected builder passes masking alone and fails binding. A one-byte
shift, truncation, extension and 11,496 single-bit flips fail.
[bodies.bin](bodies.bin) retains the full unmodified visitor.
[census.json](census.json) includes raw difference offsets, field
records and helper results.

The other path from 0x1ee5cf0 through 0x2d60af0 calls 0x27abc30
at 0x2d60d25. The JSON probe has the same 941-byte length as this FDE
but 231 bytes differ outside the source relocation fields. Of these
two visitors one qualifies, zero are raw-identical and one is excluded.

Eight direct helper bodies, including growth at 0x43bd0f0, agree
outside their own fields. In particular
the key and value readers have 385/419 and 9,602/10,095 raw bytes equal,
equal CFI and 40 and 212 identical LSDA bytes. The builder is 1,024 vs
572 bytes and ActionTracker cleanup is 202 vs 332. Local key cleanup
at 0x2783150 is 692 vs 82. Same-named 82-byte definitions in other
units cannot supply that section-local call. There is no additional
helper or sequence credit. Recursive destinations, allocator,
personality, full data and vtable closure and final link layout remain
open. No gate change. Next isolate the JSON key copy before 0x27abd36.

## Reproduce

From repository root on Linux x86-64 with cached locked dependencies,
Python 3.12.3, pyelftools 0.33, GNU binutils and rustc 1.95.0.
Use fresh output directories. No captured or probe executable is run.

```sh
set -eu
d=research/work-items/RE-001-foundation-vote-map
p=research/work-items/RE-001-node115-vote-tracker-map-28023d0
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' \
  taskset -c 0-4 cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path "$p/Cargo.toml" --target-dir work/vote26deps
for i in a b; do taskset -c 0-4 bash "$d/build.sh" work/vote26$i work/vote26deps 6; done
python3 -B "$d/census.py" work/vote26a work/vote26b >work/vote-map-replay.log
cmp "$d/offline.log" work/vote-map-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27c65a0 --stop-address=0x27c6b3d artifacts/node/115/hl-node
```

Append --write to the census invocation to regenerate census.json and
bodies.bin. Register once with `python3 -B "$d/register.py"` before
`make catalogue`.
