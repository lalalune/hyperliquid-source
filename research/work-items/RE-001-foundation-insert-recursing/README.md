# RE-001 #3906 · Recursive insertion of a 176-byte map row

Foundation, rust-alloc dependency. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base b0edc3d2a3. Can one Rust build reproduce the split path
reached from the vacant entry at 0x26def20 and its unwind cleanups?

## Observations

ELF virtual addresses, exclusive ends. The first two rows each have
one complete .text FDE peer under their own object relocation mask.
The incoming E8/E9 scan found one direct caller each.

| Function | Incoming call | Raw equal | Outside fields | LSDA bytes |
|---|---|---:|---:|---:|
| insert_recursing 0x1c71700..0x1c7258f | 0x26def6e | 3435/3727 | 3435/3435 | 132 |
| insert_entry 0x26def20..0x26df0a6 | 0x2dc1b00 | 338/390 | 338/338 | 48 |

Only 0x1c71700 receives new credit. The [existing caller](../RE-002-node115-harness-rematch-05/)
has the same compiled body hash. The object call at caller +0x4e
selects the exact insertion symbol. The seven cleanup calls in the
insertion and the first cleanup in its caller name the same local
destructor, bound to 0x1c5cef0. The other cleanup in the caller names
a separate copy at 0x26b08f0. Both reproduce the 185-byte
[record destructor](../RE-001-foundation-bulk-cleanups/) and its
four-byte fields. Their destinations agree with the earlier packet.
The four FDEs have equal CFI instruction streams and equal LSDA
payloads (60 bytes per destructor).

The 16-bit count at +0x79a is compared to eleven at 0x1c71744.
On the insertion path, 0x1c71800 stores a word at +8 with stride 8.
Multiplications by 168 and additions of 96 address a second array.
0x1c718e2 passes 1952 as the allocation size and 0x1c71e10 passes
2048. The difference fits twelve pointers starting at +0x7a0.
The branch at 0x1c7230e reaches 0x1c7248a, loading the node.rs
698:9 location and the capacity assertion at 0x4585c0.

## Interpretation and controls

[build.sh](build.sh) combines the MIT [insert probe](../RE-001-foundation-insert-2dc17f0/)
and its borrowed entry specialization with the bulk-cleanups record,
record-drop Queue and entry-2dba5e0 allocator model. A u64 key and
168-byte value explain the leaf and internal layouts. The registration
covers one relocation-qualified body, zero raw-identical bodies and
zero unmatched bodies in the selected range.

[census.py](census.py) adapts the map-promotion comparator. It checks
the complete post-ThinLTO STT_FUNC against the FDE, masking only the
four-byte operands of 52 GOTPCREL, 13 PC32 and eight PLT32 records
with addend -4. It then checks every target displacement, including
19 memcpy and nine memmove references, four assertion strings and
nine location references. The latter resolve through eight distinct
objects. It checks their source paths and coordinates, including
the entry.rs path at offset 92 in a pooled object string section.
The target uses relative pointers to those paths. Import names come
from dynamic relocations for memcpy, memmove and _Unwind_Resume.
Other GOT destinations are checked against the expected FDE starts.

All 29,816 single-bit mutations, either one-byte shift and either
one-byte length change fail for the insertion. Each redirected field
alone survives the mask and fails the destination check. The caller
rejects another 3,120 mutations, four boundary controls and 13 redirects.
Reducing the import limit from 100 to 10 gives 3662 and 296 bytes.
The earlier 176-byte Value model gives **identical** insertion and
caller bodies and relocation fields, yet binds all nine cleanup calls
to 432-byte functions. The cleanup comparison distinguishes these
models even where the insertion alone cannot.

The outer [L1Map insert](../RE-001-foundation-insert-2dc17f0/) is a
caller cross-check only. The same build reproduces its archived 1110
bytes, fields and all destinations at 0x2dc17f0. Its CFI and 76 LSDA
bytes agree. The call at 0x2dc1b00 names the compared vacant entry.
[offline.log](offline.log) retains the other direct child checks.
Five sites have extent mismatches in this build, including the
680 versus 793 byte collector and the 185 versus 358 byte payload
cleanup. Separate successful builds do not close those links here.

## Reproduce

From repository root on Linux x86-64, CPUs 0–4, rustc 1.95.0,
LLVM 22.1.2, Python 3.12.3 with assertions, pyelftools 0.33 and
Capstone 5.0.7. Sysroot only, no Cargo graph or linked execution.
The probe uses 256 requested codegen units, ThinLTO, opt-level 3
and overflow checks. Two independent builds must have identical
hashes for all 26 downstream probe objects.

    p=research/work-items/RE-001-foundation-insert-recursing
    d=$(mktemp -d work/insert-recursing.XXXXXX)
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/offline.log"
    cmp "$p/offline.log" "$d/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x1c71700 --stop-address=0x1c7258f artifacts/node/115/hl-node

Use --write on the census command to regenerate bodies.bin (insertion
then caller) and census.json. Register with python3 -B "$p/register.py"
and run make catalogue. Unresolved items include the concrete value
type, callback implementations, allocator and panic internals,
indirect callers, full exception metadata and final link. No gate
change. Next test the 281 versus 282 byte insert_mut at 0x24b98a0
under a different import limit.
