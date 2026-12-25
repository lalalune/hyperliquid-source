# RE-009 · #3910 · Height writer’s unsigned MessagePack dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All observations are static. Neither the node nor the Rust probes ran.

## Result

The unchanged [Storage checker](../RE-009-i3910-storage-reference-check/)
accepts **18 of 18 reference fields** in the 834-byte `savep::<u64>`
writer at `0x422f320`. The direct call at `+0x154` changes from `other`
to `code`. All 17 accepted fields from
[save-reference](../RE-009-i3910-save-reference/records.json) stay accepted.
[records.json](records.json) contains just this first-party caller.

| Observation | Result |
| --- | ---: |
| Raw bytes equal in the unlinked object | 770 / 834 |
| Raw bytes equal in the first linked PIE | 768 / 834 |
| Bytes equal outside 18 four-byte RELAs | 762 / 762 |
| Reference classes | 10 code, 1 data, 7 symbol |
| LSDA call sites | 8 |

[writer.py](writer.py) discards the classifier's overlay of captured operands.
It checks the actual linked caller and unlinked object, each RELA offset and
kind, unwind and exception records, and the prior
[restore placement](../RE-009-i3910-restore-placement/) against #115.
The writer body stays identical in all three compiler objects. A rebuilt
PIE can move code. The two positive links agree on portable records.

## What changes the call

[retain.py](retain.py) stages the same writer, switches the scratch
manifest from registry `rmp` 0.8.14 to 0.8.15 and retains the genuine
`rmp_serde::to_vec_named::<serde_json::Value>` specialization. It also
takes the address of `std::io::Error` drop glue in one additional Rust
module. The scratch program links at five codegen units with ThinLTO.
The dependency sources, `rmp-serde` 1.3.0 and existing save function stay
unchanged. These are fixture choices. They do not identify the original
node’s exact package versions or compilation flags.

| Rust link | Bytes in the referenced `write_uint` | Writer fields accepted |
| --- | ---: | ---: |
| Prior save-reference | 788 | 17 / 18 |
| New profile without the extra cleanup root | 658 | 17 / 18 |
| New profile with the extra cleanup root | 626 | 18 / 18 |

The actual call in the positive PIE enters the linked 626-byte function.
Its masked object digest is
`025a1d9582a66b28e56a448fa3bb8c6d1a8b09be219355a1d235816e22b3af43`,
matching #115 at `0x3d517e0` and the earlier independent
[vendor census](../RE-002-node115-thinlto-std-vendor-census-units/).
Only the eight four-byte RELAs at offsets 107, 138, 161, 257, 444, 529,
568 and 610 are masked. The dispatcher and caller come from one link.

## Remaining differences

[dispatch.json](dispatch.json) retains the negative link and a separate
classification of the positive dispatcher's eight outgoing references.
The two vector growth calls and three reserve calls agree. The other
three lead to different-sized width-specific writers.

| Offset | #115 destination | Routine | Linked bytes | #115 bytes |
| --- | --- | --- | ---: | ---: |
| +0x6b | 0x3d51d10 | write_u16 | 411 | 397 |
| +0x8a | 0x3d51f40 | write_u32 | 402 | 395 |
| +0xa1 | 0x3d520d0 | write_u64 | 419 | 404 |

The first-party score covers direct references under the existing
classifier. The dispatcher has **5 of 8** equal references on its own.
Transitive equivalence, whole-ELF identity and runtime behavior remain
open. No registry or milestone credit follows from this packet alone.

## Offline verification

From the checkout root, with the pinned node and the sibling
[save-followup](../RE-009-i3910-save-followup/) present, run the static
replay and 15 corruption controls.

```sh
p=research/work-items/RE-009-i3910-writer-followup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/writer.py"
```

Fresh classification requires the emitted compiler objects. Use Linux
x86-64, rustc 1.95.0, a C toolchain and the cached packages for the
save-reference lock plus registry `rmp` 0.8.15. Start with the three
scratch directories absent. Cargo updates only the scratch lock offline
and its SHA-256 is checked before the locked release build.

```sh
for key in a b negative
do
    nice -n 19 bash "$p/build.sh" "$key"
done
for key in a b
do
    nice -n 19 python3 -B "$p/writer.py" --link "work/writer-followup-$key" \
        --negative work/writer-followup-negative
done
```

[offline.log](offline.log) includes both positive links, the negative
build, compiler versions, warnings, hashes and rejection results. Checkout
and Cargo cache prefixes are shortened. The recorded builds reused the
cached jemalloc static archive with SHA-256
`57270df0b2d6cc7a21134ed97127ab92fe71f09d1dabf9d64e40f3fa244c03c2`.
