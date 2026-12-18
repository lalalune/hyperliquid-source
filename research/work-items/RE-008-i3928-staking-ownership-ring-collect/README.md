# RE-008 #3928: owning ring-to-vector collection before tree conversion

Component: staking/link ownership. Sole target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `120f0989056f10690d71bf72f5fde8537d040ba5`. New harness/checker: MIT.
Only authored probe programs execute. No captured instructions are executed or
emulated. No shared files, previous packets, registries or gates change.

## Question and selection

What happens to the compact ring's allocation and row order before its rows
are sorted and made into a tree? This closes a helper beneath the lowest-address
caller in worker 35's earlier ring-index packet, relationship writer 0x3ce1080.
Its direct callees already have complete compiler comparisons in latest main.
In particular, 0x3909130 is already raw-equal in wave20-mono-link; an initial
probe of that iterator was abandoned, without claiming new credit.

Following the next conversion edge reaches 0x3892d40 -> 0x3db11a0. The former
is covered by alt-l1map-library record 79; its reference to the latter is not a
complete implementation comparison of the latter. Searching the registry and
all its shards found no window starting at 0x3db11a0. Prior references in the
second-write-exits and wave20 packets do not compare this body. The earlier
ring-index, ring-insert and pending ring-growth commits were inspected with
`git log --all`; none implements this collection helper. No pending packet was
modified. Catalogue seed-candidates has no inferred address seeds.

## Observations

Coordinates are ELF virtual addresses, ends exclusive. The authenticated actual
FDE is **0x3db11a0..0x3db1462 (706 bytes)**. `observations.json` retains the FDE,
body hash, file offset, complete direct branch graph and two incoming call-edge
witnesses. `original.txt` retains every instruction and original byte of this
bounded body, with no trailing spaces.

- 0x3ce1229..0x3ce126a transfers the compact descriptor to the stack, empties
  the owner, and calls 0x3892d40. That constructor copies all 32 bytes into its
  own stack descriptor and calls this helper at **0x3892d6c**. Its next load
  reads the returned vector length, rather than a ring head.
- The helper receives the return buffer in rdi and the owning iterator
  descriptor in rsi: capacity +0, allocation +8, head +16, live length +24.
  0x3db11ac..0x3db11c6 checks length * 41 for unsigned multiplication overflow
  and the sign bit (the isize bound) before allocation or row access.
- A nonempty result allocates exactly length * 41 bytes at 0x3db11e7. Zero
  length chooses pointer 1 and capacity 0. Allocation failure passes alignment
  1 to raw_vec::handle_error; capacity overflow passes 0. These are observed
  branches, not induced allocation failures in the runtime tests.
- 0x3db1213..0x3db123c subtracts capacity once when head >= capacity, then
  separates the physical tail from the wrapped prefix. The first copy loop
  is 0x3db1270..0x3db1299; the prefix has a remainder loop and a four-row
  unrolled loop at 0x3db1360..0x3db13fb. Loads/stores at row offsets 0,16,25
  cover all 41 bytes. No sort, comparison, key mutation or tree node creation
  occurs in this helper.
- On success, 0x3db1401 tests the **old capacity**, not the live length, and
  frees the old allocation with size capacity * 41 and flags 0. Thus even an
  empty iterator with retained storage releases it. Only afterwards does it
  publish `(capacity=initial live length, pointer=new allocation,
  length=number of moved rows)` at output offsets 0,8,16.
- The cleanup block 0x3db143b..0x3db1462 also releases the old allocation if
  its capacity is nonzero and resumes unwinding. It is included in the full
  compiled comparison, not excluded as a cold tail. Reachability of allocator
  unwinding is not asserted.

The type inference is a consuming `VecDeque::IntoIter<(K,V)>` collected into
`Vec<(K,V)>`, with 41-byte, alignment-one, trivially movable rows. The probe
uses `([u8;20],[u8;21])`; the exact application enum type is not recovered.
The static wrap subtraction does not authorize malformed headers. Runtime
checks use valid standard-library-created iterators only.

## Complete source-backed comparison

`probe.rs::collect_rows` is independently authored safe Rust calling the
licensed Rust 1.95.0 standard library. It accepts the owning iterator itself;
a wrapper accepting a `VecDeque` instead produced a different 777-byte body.
The system-allocator exploratory build also differed. Those mismatches were
not padded, truncated, masked away or counted as passes.

The successful build uses the **already vendored** tikv-jemallocator 0.6.0 and
its existing pinned dependencies, unchanged. No dependency is downloaded,
upgraded or newly introduced to the repository's dependency set. Cargo.lock
and explicit repository-relative patches close this probe's offline build.
The allocator and std sources retain their own licenses; see the vendor
license files and RE-002-node115-std-census/rust-LICENSE-MIT.

Build profile: Rust 1.95.0, edition 2021, release opt-level 3, ThinLTO,
overflow-checks true, default codegen units, linker `--emit-relocs`.
Two fresh builds retain five real `.rela.text` records from the linker:

| Body offset | Kind/addend | Source symbol | Bound target |
| --- | --- | --- | --- |
| 47 | GOTPCREL / -4 | alloc::raw_vec::handle_error | slot 0x64df498 -> 0x141e264 |
| 73 | GOTPCREL / -4 | _rjem_malloc | slot 0x64df480 -> 0x6355830 |
| 626, 694 | GOTPCREL / -4 | _rjem_sdallocx | slot 0x64df4a0 -> 0x635de30 |
| 702 | PLT32 / -4 | _Unwind_Resume | PLT 0x63f0a50 |

Bindings use source symbol identity and the allocator/import roles established
in second-write-exits; they are not selected by searching for this body's
bytes. Replay checks the three RELATIVE slots and the PLT's dynamic import.
It writes only those five signed relocation fields in a temporary comparison
buffer using S+A-P. No original instruction bytes are transplanted. It then
compares **all 706 bytes without masks**. Raw source and placed body hashes,
raw equality counts and exact relocation records are retained in `offline.json`.
The comparison proves this helper under those external bindings; it does not
prove allocator internals or their entire source-to-target identity.

## Independent checks and reproduction

From repository root, without arguments:

```sh
python3 -B research/work-items/RE-008-i3928-staking-ownership-ring-collect/replay.py
make -j2 doctor verify > work/round8-35/doctor-verify.log 2>&1
```

Python 3.12.3, Capstone 5.0.7, pyelftools, the existing Image/FDE parser and its
NumPy dependency, cargo/rustc 1.95.0; Linux x86-64. Binutils observed: 2.42.
Replay builds twice into separate new directories under ignored work/, uses
`--offline --locked --jobs 2`, executes only the authored probe, and never
rewrites tracked files. `--record` is the explicit evidence-generation mode.
Logs and temporary binaries remain under work/round8-35/collect-*.

The probe independently computes rows from logical ordinals, checks every key
and value byte, capacity == live length, and fresh allocation for nonempty
results. It covers capacities 0,1,2,3,4,5,7,8,11,16,31,32,33,63,64,65,80,128,
every head and length, and all front/back consumption splits for selected
sizes. This includes empty retained storage, both sides of the caller's
64-row conversion threshold, prefix-loop remainders 0..3, full and wrapped
rings. Result: **52,615 cases, 19,070 wrapped rings, 1,769,832 row comparisons**.
These are probe tests; no claim of differential target execution is made.

Comparator controls bypass global/body hashes: each of 686 non-relocation
bytes changed separately fails full comparison; five one-byte-wrong relocation
destinations fail; truncated and extended bodies fail. They test comparator
sensitivity, not the runtime semantics of corrupted machine code.

Both fresh builds passed: 687/706 raw bytes equal; 706/706 equal after the
five actual linker relocations. Their complete source-body SHA-256 values
agree. `make -j2 doctor verify` passed; no check failure was bypassed.
The resumed pre-commit fetch advanced origin/main to `b2ebe0cd1d76501f989f9c9251794657670d54b6`;
its full registry and shards still contain no comparison starting at 0x3db11a0.
The resumed no-argument replay repeated both fresh builds and matched
`offline.json` exactly; `make -j2 doctor verify` passed again. Logs are retained
under `work/round8-35/resumed-doctor-verify.log` and `resumed-replay.json`.

No inventory or literal interpretation changes, so `make reproduce` is not
applicable. Full-suite/catalogue checks remain with the coordinator.

## Remaining gaps

No full identity or component gate is requested. This completes one previously
uncompared library helper on the staking conversion path. The row's original
Rust type, complete caller identity, allocator implementation identity,
LSDA/CIE/unwind-program equivalence, sort/dedup/tree-construction integration,
all callers, unlink semantics and whole ELF identity remain separate. Next
bounded question: place and validate the compact-to-tree constructor's other
callee/data bindings as a complete constructor, preserving this ownership edge.
