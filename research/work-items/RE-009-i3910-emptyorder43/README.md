# RE-009 #3910 — checkpoint marker order

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static Storage checkpoint evidence. **Leave both +36 fields unresolved.**
The same compiler, caller order, external entry paths, marker methods and
single-use table arrangement admit both orders in a controlled Rust build.
This packet makes no assignment, registers no windows, changes no ownership
and earns no acceptance gate credit.

## Reproduce

From a repository root with the [pinned inputs](INPUTS.sha256), Python 3.12
and Capstone 5.0.7, run the static check. The inputs were taken at
`d4566b0aaf3c228b9e6c77965a486df9ebc61e9d`. The verifier reads the
[compiler evidence](compiler.json) and independently recomputes the entire
[peer report](peers.json) from the erased image.

```sh
p=research/work-items/RE-009-i3910-emptyorder43
d=$(mktemp -d)
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/verify.py" > "$d/replay.log"
cmp "$p/replay.log" "$d/replay.log"
```

To regenerate the compiler evidence, use a Linux x86-64 host with the
installed rustup toolchain in [build.log](build.log), rustc 1.95.0, LLVM
and LLD 22.1.2. Both clean runs used the same Ubuntu host, cc 13.3.0,
Python 3.12.3 and one low-priority CPU. The full executable and toolchain
hashes may be sensitive to the local system libraries and build tools.

```sh
bash "$p/rebuild.sh" "$d/proof" > "$d/build.log"
bash "$p/rebuild.sh" "$d/repeat" > "$d/repeat.log"
cmp "$p/build.log" "$d/build.log"
cmp "$d/build.log" "$d/repeat.log"
cmp "$p/compiler.json" "$d/proof/compiler.json"
cmp "$d/proof/compiler.json" "$d/repeat/compiler.json"
```

The two compiler extractions agreed byte for byte. The static
[replay](replay.log) agreed on macOS and Linux. No node, probe executable
or shared object was run. The rebuild compiles the independent
[probe](probe.rs) with the repository's existing
[groups.rs](../RE-002-node115-elf-root-groups/groups.rs) offline.

## What remains visible in the node

The two addresses, field offset, table alternatives and two-part wrapper
hypothesis are inputs from an earlier checkpoint investigation. This is a
retrospective test of a proposed inference. It does not measure discovery
on a new sample. [erase.py](erase.py) authenticates the whole ELF once per
fill, parses the FDE ranges, clears all 101 bytes at each of `0x2600ae0` and
`0x2600b50`, and removes both parsed records before the search. It also
clears the raw unwind, header and exception sections. With both bodies
absent, the full report agrees for fills 0x00 and 0xcc. No forecasts, local
body hashes, registry rows or observed field values from either caller
enter the test. The file digest only authenticates the supplied image.

* The LEA at `0x2e4a810+120` names `0x6453298`. Its 8-byte, align-8 input
  uses `0x2600ae0` and constructor `0x2600a90`. The other exterior path at
  `0x22a11e0+83,+111` calls that constructor and then `0x2600b50`. The
  77-byte constructor agrees in shape with the compiler after removing
  only four-byte fields +11 and +73. This distinguishes the roles.
* The two 40-byte tables `0x64531a0` and `0x64531c8` have zero drop, size
  zero, alignment one and exactly the same two RELATIVE method pointers
  to `0x2cf1260` and `0x2a5f3c0`. The 12-byte visitor agrees raw with the
  compiler. The six-byte constructor agrees after removing the four-byte
  displacement at +2 and jumps via `0x64df4f8` to `0x141a020`.
* [verify.py](verify.py) tests every possible four-byte field in erased
  `.text` whose signed displacement from the field end would reach either
  table start. No hit survives. No `.rela.dyn` RELATIVE addend points into
  either table. This search covers direct RIP LEAs and rel32 calls. It
  cannot exclude computed addresses, fields followed by immediates,
  interior code references or other relocation classes.
* The same exterior path also references `0x6453270`, whose visitor
  `0x26e6d40` calls the methods `0x14196d0` and `0x14199b0` through slots,
  then calls `0x2a5f3c0` and `0x2b81650` directly. Its 164-byte sibling
  `0x26e6c90` instead uses `0x141b3b0`, `0x141b3c0`, `0x2a5f3c0` and
  `0x23924f0`. They agree after clearing four-byte fields +61, +91,
  +121 and +150. Both terminal visitors equal `0x2cf1260` byte for byte.
  Neither identifies the candidate tables. Other ZST tables at
  `0x6451780` and `0x6437b08` share just one method apiece with the pair.

## Held-apart peers

Of 254 other 101-byte FDEs, 32 match all 89 non-relocation bytes of the
Rust probe. The probe has PC32 at +15 and +36 and PLT32 at +92, each four
bytes with addend -4. All 32 call `0x41ae280`. Twenty have a nonzero-size
second table and remain listed separately with size, alignment and drop
address. Twelve use an 8-byte, align-8 first table and a zero-size, align-1
second table with the same visitor bytes and equivalent constructor jump.
Ten first visitors are `0x14199b0` and two are `0x141b3c0`.

For every adjacent pair 112 bytes apart sharing the first table and
identical second methods in consecutive 40-byte tables, the full scan gives

| Earlier caller | Later caller | Later minus earlier marker address | Text references in that order |
|---|---|---:|---|
| `0x3f7a840` | `0x3f7a8b0` | +40 | 1, 1 |
| `0x4305d40` | `0x4305db0` | −40 | 4, 3 |
| `0x46f5490` | `0x46f5500` | −40 | 4, 3 |

The two descending pairs reuse the same marker tables. Only one distinct
pair is single-use. Every visible peer has a table parent while the erased
pair has one table path and one direct path. These observations give no
independent replication of a rule for this particular topology.

## Controlled compiler counterexample

The model uses a word and a zero-sized marker parameterized by a Rust const
generic. `dynamic` returns a trait object. `direct` calls the shared
constructor and the other visit specialization. An additional method
`inspect` visits one word and one marker through trait objects. The only
change between builds a and b is the marker specialization in `inspect`.
LLVM removes both table references there. The only remaining relocation
inside that method is to `word_out`. All four trials use genuine rustc
output with ThinLTO and 16 requested codegen units. No byte rewriting,
section pinning, linker script or target code enters compilation.

[compiler.py](compiler.py) compares every byte across seven emitted objects,
checks symbol identity at the actual relocation offsets and resolves the
two entry paths independently. In the main trial the only differences in
the entire object set are bytes 3476 and 3548 of the owning object.
They exchange symbol indices 29 and 30 in ELF64 RELA records for field
+36. The section names, unlinked code, both table headers and method
relocations are unchanged. Each marker table has a single reference.
The ordinary LLD shared link differs at offsets 3988 and 4100 only,
both inside the corresponding +36 operands. The shared link uses
`-Bsymbolic` so the two exported functions bind locally and leaves
external allocator and word imports unresolved.

A second trial uses Rust's standard final link with local stand-ins for
the leaf and word operations. Its full 2,168,736-byte PIEs differ only at
106132 and 106244 in the two caller operands and at 812–831 in the GNU
build ID. The probe's grouping helper is 311 bytes against 347 bytes in
the node. The full-link marker constructor uses a five-byte direct jump.
This is a counterexample to deciding order from the tested properties.
It does not imply identical complete node source, original codegen-unit
membership or the presence of this specific ancillary function.

| Trial | Change common to both variants | Differing object bytes | Differing shared-link bytes |
|---|---|---:|---:|
| sibling | Earlier `inspect` emitted | 2 | 2 |
| swap | Exchange which wrapper type has the dynamic path | 2 | 2 |
| absent | Remove the retained reference to `inspect` | 0 | 0 |
| late | Rename the trait to `Wrapper`, placing `inspect` after both callers | 0 | 0 |

The last two controls show why a successful ordered build in isolation
is insufficient. Five further controls reject a missing symbol difference,
an unexplained linked byte, a changed marker method, an exterior text
reference and an interior RELATIVE pointer. A synthetic displacement scan
tests fields across a 64 KiB search boundary and at the final file word.
A stronger result would require separate evidence of the original
compiler's concrete per-type table identity or an independent reference.
