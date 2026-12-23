# RE-001 #3906 · Promotion of a 112-byte row with nested vector cleanup

Foundation dependency rust-alloc. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 25a15122fe. Can the promotion called by the
[exchange insert](../RE-001-foundation-insert-2dc83f0/) be reproduced
together with both vector cleanups?

## Evidence

The direct E8/E9 scan finds one call at 0x2dc855b in 0x2dc83f0.
ELF virtual addresses 0x23afcc0..0x23afe58 cover a full .text FDE.
The post-ThinLTO BTreeMap::from_iter symbol over VecDeque::IntoIter
has the same 408-byte extent. 370 bytes agree raw and 368/368 agree
outside six PLT32 and four GOTPCREL fields (four bytes each, addend
-4). One qualified function, zero raw-identical, no masked twin.
The CFI programs and all 28 LSDA bytes agree.

The empty case at 0x23afdbf clears the root and length, calls
0x2327d60 and conditionally frees capacity times 112. The nonempty
path skips sorting for one element, chooses insertion sort below 21
and calls through 0x64e56a8 otherwise. It requests 1248 bytes for
the leaf. The unwind path calls 0x242d220 before resuming.

| Direct callee | Built / target bytes | Result in the same build |
|---|---:|---|
| 0x23650a0 deque collector | 1167 / 1227 | miss |
| 0x1ceaf20 bulk_push | 3032 / 3323 | miss |
| 0x2327d60 Vec::drop | 273 / 273 | 269 raw, qualified |
| 0x26d0080 insertion sort | 344 / 344 | raw equal |
| 0x242d220 drop_in_place | 36 / 36 | 28 raw, qualified |

The three matching callees have identical CFI and no LSDA. The
36-byte cleanup calls the same 273-byte loop. Both refer to the
sdallocx slot 0x64df4a0. These secondary checks receive no credit.
[census.json](census.json) retains the compact object bodies, offsets,
destinations, GOT resolutions and unwind comparisons. The verifier
checks the _Unwind_Resume PLT import and all four relative GOT slots.
No other data or vtable operand appears in the promotion.

## Model and limits

[types.rs](types.rs) models the layout inferred from the
[nested drop loop](../RE-001-i3906-nested-stride-112/). A u64 key
precedes a 104-byte value. The first three buffers hold 16-byte
elements and the last holds strings. The non-unwinding release ABI
models the observed cleanup edges. It does not establish the original
ABI, application type or element names. The Rust ABI control keeps
the same field drops but produces 472 bytes. With the model unchanged
and default inlining the result is 398. Both diverge at +0x54.

The verifier rejects both one-byte shifts, truncation, extension,
all 3264 single-bit changes and ten individually redirected operands.
The [separate collector match](../RE-001-foundation-wide-collect/)
does not close the two misses above. The allocator, large sort, error
and resume implementations, final link and whole-node identity remain
open. No gate change. Next test which codegen partition keeps the
collector and the nested drop loop together.

## Reproduce

From the repository root on Linux x86-64 with CPUs 0–4, rustc 1.95.0,
Python 3.12.3 with assertions, pyelftools 0.33 and Capstone 5.0.7.
The MIT [wide promotion](../RE-001-foundation-wide-promotion/) supplies
the allocator model, second row type and comparator. Two clean builds
must agree on all four downstream object hashes. Only sysroot crates
and the probe rlib are used. Static comparison only.

    set -eu
    p=research/work-items/RE-001-foundation-nested-promotion
    d=$(mktemp -d work/nested-promotion.XXXXXX)
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/offline.log"
    cmp "$d/offline.log" "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x23afcc0 --stop-address=0x23afe58 artifacts/node/115/hl-node

Use --write on the census command to regenerate the archive.
After staging the packet, register with python3 -B "$p/register.py"
and regenerate with make catalogue.
