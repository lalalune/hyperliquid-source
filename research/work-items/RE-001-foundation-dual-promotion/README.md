# RE-001 #3906 · From a 168-byte deque row to a B-tree

Foundation, rust-alloc dependency. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 435cc5d468 and the [two loaders](../RE-001-foundation-dual-loader/).
Does the [inventory lead](../RE-001-node115-foundation-owned-inventory/)
at 0x23b8640 instantiate the standard BTreeMap collector?

## Observations

One full .text FDE [0x23b8640, 0x23b87f1), ELF VAs. One direct call
in the E8/E9 scan at 0x2dbc374 in the [L1Map entry](../RE-008-node115-l1map-entry-global-layouts/)
FDE starting at 0x2dbc240. The promotion calls 0x237cd20 at 0x23b866c
and tests the row count against zero, one and 21. The 2..20 path
calls 0x26cb410. The longer sort loads slot 0x64e5950, which resolves
to 0x4f3f380. At 0x23b86a7 the allocation size is 0x748. The length
word initialized at 0x23b86c6 is at node +0x742. The end calculation
at 0x23b86e6 scales by 168. At 0x23b872e the collector calls
0x1cee690. These are the widths, offsets and bulk entry point of the
two-map loader.

[census.py](census.py) rechecks the earlier entry, [deque collector](../RE-001-foundation-deque-collect/)
and bulk loader bodies, FDE sizes, hashes and resolved operands.
The four ranges on that path use separate builds. Only this promotion
is registered here. The masked peer at 0x5168770 reaches different
helpers, including 0x4cf8ae0 at the bulk call.

## Comparison and limits

The [cross-crate build](build.sh) uses the MIT allocator, roots,
Value layout and source split from [unwind-pair](../RE-001-foundation-unwind-pair/).
The [record](types.rs) pairs two small-or-tree maps with 96 bytes,
using the inner layouts of the dual loader. The alternate [layout](peer.rs)
follows the MM entry witness with 64-bit keys and 8- and 32-byte values.
It emits the same 433 bytes and relocation fields. The collector alone
cannot distinguish those inner types. The distinct 0x8e and 0x196
node length offsets in the two inner dying_next targets support the
12- and 36-byte unpadded key/value totals of the dual loader probe.

Two clean four-unit builds agree on all downstream object hashes.
One complete BTreeMap::from_iter STT_FUNC, 388/433 raw, 385/385 outside
12 compiler PLT32 and GOTPCREL operands with addend -4. Zero raw-equal.
CFI and 48 LSDA bytes agree. The verifier checks each destination,
GOT resolution, import and opcode. The insertion sort (252/256 raw)
and both references to local vector cleanup (170/194 raw) match outside
operands. In this build the deque collector is 1182 against 999 and
the bulk loader 2807 against 3024. [census.json](census.json) retains
these negative bodies and the five-unit control (635 against 433).
[offline.log](offline.log) records rejection of length and alignment
changes by one, 3464 bit mutations and 12 masked redirects. No direct
vtable operand identified. Original types, indirect callers, a joint
build matching the two mismatched children, linked unwind metadata and
deeper sort and runtime closure remain open. No gate change. Next test
whether separating the two inner map instantiations preserves the
collector under the dual loader import limit.

## Reproduce

Linux x86-64 CPUs 0–4, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3 with assertions, Capstone 5.0.7 and pyelftools 0.33.
Sysroot only, opt-level 3, overflow checks, ThinLTO, inline threshold
225 and a no-op linker. No target or probe execution. From the root

    p=research/work-items/RE-001-foundation-dual-promotion
    d=$(mktemp -d work/dual-promotion.XXXXXX)
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x23b8640 --stop-address=0x23b87f1 artifacts/node/115/hl-node

To regenerate use --write after the build directory on the census
command, then python3 -B "$p/register.py" and make catalogue.
