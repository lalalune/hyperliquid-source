# RE-004 #3908 per-user spot event emission at 0x51fbf70

- Component `assets`, Linux x86-64 node #115 SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference checkout `9a8b13e0d1`. Independently authored Rust in `emit.rs`.
  One relocation-qualified writer. Field names and domain types are inferences.
  No node or visor execution, no gate request.

## Reproduce

From the repository root with the pinned compiler and cached locked crates:

```sh
p=research/work-items/RE-004-per-user-events-115
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump -d -Mintel --start-address=0x51fbf70 --stop-address=0x51fc3e0 "$elf"
objdump -d -Mintel --start-address=0x54addaf --stop-address=0x54addc5 "$elf"
objdump -d -Mintel --start-address=0x2f14821 --stop-address=0x2f14834 "$elf"
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
```

`replay.sh` reuses the p02c locked release dependency build for tikv-jemallocator.
It compiles the probe twice into separate directories under ignored work/ with
rustc 1.95.0, edition 2024, opt-level 3, overflow checks, 16 CGUs, ThinLTO.
Only the offline controls execute. See `offline.log` for versions and hashes.
The initial generation used the same command with `--generate`. Registration
uses this packet's `census.py` with the existing driver:

```sh
PYTHONPATH=$p:tools python3 -B -c 'import runpy;runpy.run_path("research/work-items/RE-004-node115-spot-pair-books/register.py")'
```

## Observations

FDE 0x133135c covers VA [0x51fbf70,0x51fc3d5), file [0x51faf70,0x51fb3d5).
Eleven following CC bytes are excluded. Call 0x54addba in FDE starting
0x54a9c70 uses the RELATIVE slot 0x64ebc38. The event builder's location
load at 0x2f14821 in 0x2f145c0 points through 0x6461798 to
`l1/src/spot_meta.rs` line 590 column 25. The checker repeats that edge from
RE-001-node115-loc-edge-2f14821. This supports the assets association.
RE-004-i3908-p02b-event-writers supplies context for the state header.

The sentinel 1 << 63 at state +0x478 takes the no-output path. Input +0x10
has a separate sentinel selecting the tree. With no sink the deque storage
is released via a tail jump for nonzero capacity and the tree is drained.
With a sink, the loop takes 32-byte deque entries in logical order or obtains
a tree position from 0x51dcbd0. A 20-byte key and one 64-bit value survive.
For each entry the calls and copies at offsets relative to the writer are:

- +0x289 uses 0x64e8bc0 to reach 0x2f145c0. In addition to the per-entry
  value it receives input +0x48 by address, words +0x38, +0, +0x40, +0x30,
  and the double at +8. A local result starts at rsp+0x200.
- +0x294 reads state +0xb68. +0x29e uses 0x64e0990 to reach 0x1629690
  (registered chrono Utc::now). +0x2aa uses 0x64e8bd8 to reach 0x2f14860.
- +0x2d8 copies 296 converted bytes to row +24 after the key through
  memcpy at GLOB_DAT 0x64df508. The 24-byte header at state +0xb50 is
  copied separately. +0x311 calls 0x51cab10 with sink, flag, current time,
  row and header. The loop frees buffers at event offsets 32, 56 and 80,
  with a niche check for the third. The landing pads at +0x438 and +0x43d
  distinguish iterator-only cleanup from event followed by iterator cleanup.

## Implementation and comparison

The model uses an owned VecDeque or BTreeMap, opaque word arrays and string
storage. Pair, value, rate, amount, extra and metadata are working names.
No particular amount unit, signedness, full event schema or sink layout is
established. The builder, clock and conversion are external Rust ABI boundaries.
The local send boundary models an unwinding call. An initial non-unwinding
boundary gave 1109 bytes and held the niche constant in R13 across the loop.
Allowing send to unwind recovered event-pointer reuse and the target layout.

`bodies.bin` is the raw .text.emit from the relocatable object. `census.json`
retains target bytes, unmodified object relocations, placements and unwind
records. Both builds give 1057/1125 raw and 1057/1057 outside 17 four-byte
PC-relative fields. All 1125 bytes agree after placing those fields. Only
this FDE matches among 17 same-size .text FDEs. The checker verifies direct
destinations, RIP slots, the memcpy import and _Unwind_Resume PLT binding.
CFI instructions agree, excluding linked pointer fields in the frame headers
and CIE personality reference. All 52 LSDA bytes agree. Personality identity
and whole-ELF relocation equivalence remain outside this comparison.

All 1125 single-byte flips and 17 destination increments fail. Five Rust
controls cover field offsets, disabled emission, empty maps, wrapped deque
duplicates, zero and maximal words, multi-node tree order, negative zero and
a failing send. The controls use doubles and do not establish binary identity.

Event drop 0x51c44d0 (63/75 raw) and iterator drop 0x51aef40 (83/90 raw)
also place exactly. The same-build dying_next at 0x51dcbd0 has 141/938 raw
and 769 differences outside relocation fields. All three already have registry
entries and receive no credit here. No vtable operand occurs in this body.
The send, conversion and builder internals remain open in this comparison.
Next question: which parts of the 296-byte row does 0x51cab10 serialize?
