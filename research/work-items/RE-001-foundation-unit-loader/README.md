# RE-001 #3906 · Bulk loading a second map with zero-sized queue entries

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, rust-alloc dependency. Source base 94ce27b5dc.
Does the second queue require storage in this 96-byte row?

## Observations

The full .text FDE [0x1cdba00, 0x1cdc734) has one direct E8
reference at 0x23b7f39 in the 0x23b7e60 caller. The latter has an
existing comparison under [state decode](../RE-005-i3912-l1map-rmp-visitors/).
The equality path compares 32 key bytes at 0x1cdbcd8 and 0x1cdbce1.
The first queue release scales capacity by 32 at 0x1cdbd6d. Its
alternative tree path calls 0x244be40 in a loop at 0x1cdbda8. The
second map test at 0x1cdbdb8 jumps directly to the next iteration for
queue storage. Only the tree case adds eight and calls 0x24752b0 at
0x1cdbdce. That helper recurs on unwind at 0x1cdc6e8.

## Compiled comparison

[main.rs](main.rs) instantiates the borrowed L1Map insert with a
32-byte key and a pair of maps. The inner queue rows have sizes 32
and zero. Both a unit key and an uninhabited second key give the same
3,380-byte NodeRef::bulk_push and relocation descriptors. This supports
the layout and leaves the concrete types unresolved. The tree release
at 0x24752b0 also explains the [empty-key reader](../RE-001-foundation-empty-2de2820/)
helper. Here its full 730 bytes agree outside six fields, 706 raw.

One complete post-ThinLTO STT_FUNC compares at 3,245/3,380 raw and
3,240/3,240 outside 35 four-byte operands. Only compiler relocations
with addend -4 are masked. CFI and 88 LSDA bytes agree. The full
FDE scan also finds 0x4cd28c0 outside this lane. Only 0x1cdba00
enters the registry. [census.py](census.py) checks the operand
destinations, runtime import names, GOT slots, assertion strings and
node.rs locations using the [map-loader checks](../RE-001-foundation-map-loaders/).
No direct vtable reference appears.

Five direct helper calls agree outside relocation fields, including
both calls to 0x24752b0. The two calls at 0x1cdc6fd and 0x1cdc712
target 0x1c55120. The **referenced** 255-byte pair drop only agrees
at 122/231 unmasked bytes. The other codegen unit emits a distinct
local copy matching 231/231, 236/255 raw. Its six destinations agree
with the expected queue, tree and unwind edges. [census.json](census.json)
preserves both candidates and the failed comparison. No helper is
credited. The local symbol selection, deeper helper graphs, runtime
implementations, indirect callers and linked unwind metadata remain
open. Next isolate the first drop call's position under separate
crate instantiation of the map pair. No identity gate change.

## Reproduce

Linux x86-64 CPUs 0–4, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3 with assertions, Capstone 5.0.7, pyelftools 0.33.
Sysroot only, two CGUs, opt-level 3, overflow checks and ThinLTO
import limit 100. Both object hashes agree across clean builds.
Limit 120 gives 4,217 bytes and fails the extent check. All 27,040
single-bit mutations, shifts and length changes by one, and redirects
of every masked operand fail. [offline.log](offline.log) records
the results. Static reads and compilation only.

    p=research/work-items/RE-001-foundation-unit-loader
    d=$(mktemp -d work/unit-loader.XXXXXX)
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x1cdba00 --stop-address=0x1cdc734 artifacts/node/115/hl-node

Use --write on the census to regenerate the archive. Initial
registration uses python3 -B "$p/register.py" and make catalogue.
