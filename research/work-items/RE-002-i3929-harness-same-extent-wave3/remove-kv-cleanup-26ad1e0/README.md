# RE-002 #3929 · Cleanup of a removed pair at 0x26ad1e0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [caller study](../remove-kv-26dfaf0/README.md) left the call operand at
offset 222 open. A new [Rust probe](probe.rs) generates both the caller and
the pair destructor, connected by a compiler PLT32 relocation. The destructor
has the same body and relocation geometry as the existing
[global votes decoder candidate](../../RE-008-alt-global-votes/census.json).
The shared machine code supports a layout hypothesis. The original concrete
types and the application that owns this call remain unknown.

## Finite caller placement

The [replay](replay.py) checks the new caller's full 240-byte compiler section
and the earlier eleven predictions, including its tracking helper digest and
the new object payloads. Among 124 complete .text FDEs of this size only
0x26dfaf0 matches outside the object fields. Among 2,066 complete 115-byte
FDEs, eleven match the compiler's pair cleanup outside its five fields.
Only one of the eleven signed PC-relative placements at +222 reconstructs
the full 240-byte caller. It reaches 0x26ad1e0. Caller equality selects the
address, so this is a finite comparison. All ten failed trials remain in
[comparison.json](comparison.json).

## Independent cleanup placement

Excluding 0x26ad1e0, all five other lower-half copies agree on both container
destinations, both size-aware deallocator slots and the unwind stub.
Placing these five predictions gives **115/115 raw-equal bytes** at
0x26ad1e0. Perturbing any prediction by eight breaks equality. Using the
five upper-half copies instead leaves seven differing bytes.

At 0x26ad1e5 the function reads a qword at pair offset 104. Negating this
value overflows only for 0x8000000000000000. That case tail-calls
0x247ca00 with the address of offset 112. Otherwise the caller drops a
ring at offset 104 via 0x24f9fc0. On normal return and during unwind,
nonzero capacity releases the pointer at offset 112 using capacity times
96 and zero flags. The zero-capacity branch skips the release.

## Ring rows and tree values

The nested probe models an optional 32-byte key followed by an enum of a
VecDeque and a BTreeMap. Each value holds two more such containers for
32-byte and 20-byte keys. The alternative probe preserves the sizes and
uses an opaque potentially unwinding destructor. The two probes emit
identical caller and pair bodies, but their descendants differ.

| Address | Comparison | Equal outside actual ELF fields |
| --- | --- | ---: |
| 0x24f9fc0 | Ring drop, nested probe | 226/226 |
| 0x24b34a0 | Ring unwind guard, nested probe | 84/84 |
| 0x24ae690 | Key and value in a 96-byte row, nested probe | 248/248 |
| 0x247ca00 | Tree drop loop, opaque probe | 177/177 |
| 0x242ed10 | Separate 64-byte value, nested probe | 248/248 |

The 276-byte functions at 0x24ae690 and 0x242ed10 distinguish the two
representations. Four calls in the ring loop and two in its unwind guard
drop the entire row. The tree loop scales its index by 64 and passes the
value alone. The two destructors have the same inner destinations but
access the two containers at +32/+64 and +0/+32 respectively. Their
non-tree paths size the two allocations in units of 32 and 20 bytes.
Swapping the two functions fails outside their relocation fields.

These are local comparisons. The nested probe's tree loop is 194 bytes
against 201, and the opaque probe's ring loop is 294 against 262. The
opaque destructor is 45 bytes and models only the calling convention.
Further down, the inner iterator is 958 bytes against 938 and the
845-byte tree drop still differs at 14 non-relocation positions.
The original wave 3 negative, prior studies, registry and gates remain
unchanged. No additional first-party or whole-node credit is claimed.

## Offline checks

From the repository root use Rust 1.95.0, the cached wave 2 Cargo lock
and pyelftools 0.33. Choose a fresh output directory. The [build](build.sh)
uses PIC, ThinLTO, optimization level 3 and 16 codegen units. It compiles
the probe but never executes it. The node is read only as ELF data.

```sh
p=research/work-items/RE-002-i3929-harness-same-extent-wave3/remove-kv-cleanup-26ad1e0
d=work/cleanup-26ad1e0
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=4 sh "$p/build.sh" "$d"
python3 -B "$p/replay.py" "$d" > "$d/comparison.json"
cmp "$p/comparison.json" "$d/comparison.json"
PYTHONPATH=$PWD:$PWD/tools:$PWD/tests python3 -B -m unittest -v \
  test_audit_i3929_harness_same_extent_wave3_115 test_sysroot_residual_census_115
```

The [offline log](offline.log) includes two comparison hashes and
the original test results. Rust sysroot [copyright](../../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT terms](../../RE-002-node115-std-census/rust-LICENSE-MIT) apply.
