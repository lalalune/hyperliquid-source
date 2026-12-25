# RE-010 #3919 | Where do Locus and BolePool reuse map decoders?

Exchange, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static dependency comparison. No gate change.

## Observations

All three Locus readers have direct calls to two sequence helpers. Each
helper decrements the remaining count at +8 only when nonzero. It calls
the decoder the parent also calls directly, then copies part of a
successful result via GOT entry 0x64df508 (R_X86_64_GLOB_DAT, memcpy).
The observed code and frame bounds below are ELF VAs with exclusive
ends. [offline.log](offline.log) includes all twelve caller PCs.

| Parent | BolePool helper | Shared decoder | ExchangeCounters helper | Shared decoder |
| --- | --- | --- | --- | --- |
| 0x1ac8460 | 0x18bd1f0..0x18bd29e | 0x1b1c130 | 0x18b92a0..0x18b9365 | 0x1bfd160 |
| 0x332c430 | 0x3042a30..0x3042ade | 0x3309630 | 0x30426a0..0x3042765 | 0x32a1740 |
| 0x49abeb0 | 0x488f480..0x488f52e | 0x495bae0 | 0x488f200..0x488f2c5 | 0x4b9c390 |

In the 174-byte body, the exhausted path at +0x69 writes 2 at output
+0. A decoder tag of 2 instead selects the error path, which writes 3.
Success copies 0x128 bytes to +0x28. In the 197-byte body exhaustion
clears output +0x10 and +0. A zero dword at decoder result +8 selects
the error path setting +0 to 1. Success copies 0xd0 bytes to +0x38.
These different result layouts also occur in the rebuilt Rust.

## BolePool to BucketLimits

Within each 16,670-byte BolePool reader the same 116-byte sequence
helper is called at +0x2b1b, +0x2b6f, +0x2c32 and +0x2c86. Its only
relocation is a four-byte PLT32 operand at +29 with addend -4.
The decoder reached there is also called at +0x4f0, +0x7ff, +0x932
and +0xb9d directly in the parent. These 24 sites are checked by
complete parent disassembly. The compiled BolePool symbol references
each of the corresponding Rust symbols four times.

| Parent | Sequence FDE | BucketLimits decoder |
| --- | --- | --- |
| 0x1b1c130 | 0x18bc680..0x18bc6f4 | 0x19f8210 |
| 0x3309630 | 0x3042d20..0x3042d94 | 0x3294480 |
| 0x495bae0 | 0x488fec0..0x488ff34 | 0x4ae1940 |

At 0x18bc68d a zero remaining count branches to 0x18bc6bb,
which zeroes the qword at output +8 and returns tag 9. Otherwise
0x18bc68f decrements the count before the call at 0x18bc69c.
A result tag other than 9 takes the error copy at 0x18bc6cc.
Success copies 16 bytes from stack +8 into output +8. In the
parent, 11 bytes from each call instruction the tag is compared
to 9. The zero test at +29 and conditional moves at +37 and +59
select the two immediates at +32 and +54 when the returned first
qword is zero. In sequence order the count and duration pairs are
(50000, 86400000), (10, 60000), (100, 60000), (10, 60000).
The harness suggests fields pmdl, pml, ubgl and ubul, and
NonZeroU64 milliseconds as the niche. The 4,578-byte child
symbol has the same unplaced hash as the three foundation
[reader records](../RE-002-node115-elf-rmp-struct-readers/records.json)
(model 1026). No new credit for these children.

## Attribution and controls

The [MIT state harness](../RE-008-fam-a-order-decoders/state/l/src/locus.rs)
at 7f9d28442f supplies the candidate field types and compile-time size
checks. In the same build, each Locus any_inner calls both a typed
SeqAccess::next_element and a field any_inner. The sequence function
calls the very same field symbol. The direct and nested paths support
the map and sequence interpretation of blp and ctr. Earlier work on
[Locus](../RE-008-fam-a-order-decoders/README.md) describes the
surrounding state and placeholder field types.

The [wide sequence packet](../RE-010-i3919-wide-seq/README.md)
already registers the three 174-byte placements. They are controls
only (501/522 raw). Six new dependency FDEs total 939 disjoint
bytes, 909 equal raw and 903/903 equal outside nine RELA operands.
All six qualify after placement, none whole-body raw equal. Count
the two distinct new source bodies once (197 + 116 bytes). The
487-byte pool also retains the 174-byte control. No first-party
exchange bytes are added. Each fixed-byte census finds exactly
three peers. The direct parent call supplies an independent
destination and swapping siblings fails.

The 174 and 197 byte bodies have two four-byte fields each with
addend -4. The direct PLT32 call operand is at +36 or +37 and
the GOTPCREL operand at +139 or +97 respectively. Replaying at observed addresses gives complete equality.
The verifier rejects shifted destinations, shifted starts and a bit
flip at every byte, checks the unwind programs, and requires agreement
between two builds. [census.json](census.json) records the symbol names,
relocations, CIE and CFA bytes, body hashes and conflicting extents.

## Reproduce

Source base 99dbb52ccc. From the repository root on Linux x86-64 with rustc 1.95.0, Python 3,
pyelftools 0.33 and Capstone 5.0.7. The build uses the locked workspace,
release ThinLTO and saved objects with the final link suppressed. No
probe or captured executable runs.

```sh
set -eu
p=research/work-items/RE-010-i3919-exchange-locus-elements
d=$(mktemp -d work/locus-elements.XXXXXX)
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in a b; do bash "$p/build.sh" "$d/$n"; done
python3 -B "$p/check_elements.py" "$d/a" "$d/b" >"$d/log"
cmp "$p/offline.log" "$d/log"
```

Initial capture uses --write. Registration uses --register through
RE-008-alt-state-decoders/census.py.

## Open questions

The compiled Locus reader spans 23,650 bytes versus 23,802, 23,645 and
23,802. Its BolePool decoder spans 16,698 versus 16,670. ExchangeCounters
spans 9,304 versus 9,458. No comparison credit is taken for these
parents or children. The result does not identify all contained types,
vtable or data placements, the external memcpy implementation, or
the original link arrangement. Next isolate the first differing block
in the BolePool decoder while retaining both incoming edges.

## Registration

All six windows are registered on main by
[RE-008-node115-vendored-p02-decoders](../RE-008-node115-vendored-p02-decoders/) with the same compiled bodies. Those
entries stand. This packet registers nothing. It stays as a second build and because the Locus drop packet uses its
build.sh.
