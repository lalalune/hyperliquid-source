# RE-001 #3929 · Three ordered set projections

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 46381636e5. All three are rust-alloc dependencies. Can the
history, removal and set difference projections be reproduced as
BTreeSet::from_iter over different input iterators?

## Evidence

All addresses are ELF VAs. These empty-attribution S3 rows cover full
FDEs. The verifier decodes their callers from FDE starts and checks
the call sites below.

* History, consensus allocation. At 0x2af67ea, 0x2af694d and 0x2af6dd9
  the [history producer](../RE-008-node115-execution-history-producer/)
  at 0x2af6580 calls [0x22bad90,0x22baf8e), row 17012, LSDA 0x209500.
  Iterator+64 supplies a count multiplied by 20 with unsigned and
  signed size checks. At 0x22bae2d it calls the [key fill
  loop](../RE-008-i3926-consensus-rebuild-key-collector/) at 0x2506ac0.
  The output length drives the empty and singleton paths. The short
  sort is 0x26c8910, the large sort is slot 0x64e4df8 → 0x4f3cef0
  and the leaf allocation is 232 bytes. Bulk push goes to 0x1cdcdb0.
  The independently compiled probe copies borrowed 20-byte keys.
* Removal, exchange allocation. [Perp](../RE-010-node115-exchange-perp-removal/)
  at 0x23ebea0 calls at 0x23edc34 and 0x23ee437. [Spot](../RE-010-node115-exchange-spot-maker-removal/)
  at 0x23f0a80 calls at 0x23f2cd2 and 0x23f34c7. The destination
  [0x22bc320,0x22bc4fe), row 17018, LSDA 0x2095f8, takes a pointer
  pair. Equal pointers give an empty set. It allocates one quarter
  of the input span, copying one qword per 32 bytes in groups of four
  and a scalar tail. The first word is the order ID. Singleton skips
  sorting. Below 672 input bytes the short path uses unsigned insertion
  sort, otherwise slot 0x64e4df0 → 0x4f3b740. Final builder 0x243c310.

* Difference, consensus allocation. The [mempool caller](../RE-001-node115-flat-value-set/)
  at 0x2e157c0 calls 0x23168c0 then passes the resulting cursor to
  [0x22bfdb0,0x22c023f) at 0x2e16701, row 17032, LSDA 0x209888.
  The collector copies 160 bytes. The first and subsequent steps at
  0x22bfddd and 0x22bffc3 call 0x22b3b10. Each hit copies twenty
  bytes. Capacity uses a saturating difference of remaining counts
  on the search path. The compiled iterator is BTreeSet::difference
  followed by copied. Both assertion locations at 0x642cce8 resolve
  to core/src/iter/traits/exact_size.rs line 122 column 9 in both
  binaries, including the compiler commit in the path. The role of
  each input set remains unknown.

## Comparison

| Start | Raw | Equal outside fields | Fields | Mutations rejected |
| --- | --- | --- | --- | --- |
| 0x22bad90 | 464/510 | 462/462 | 12 | 526 |
| 0x22bc320 | 450/478 | 450/450 | 7 | 489 |
| 0x22bfdb0 | 1,097/1,167 | 1,091/1,091 | 19 | 1,190 |

Three distinct compiler bodies, all normalized-only. Two links of each
probe agree including .text hashes. census.json retains raw differences,
target and linked FDEs, symbols and destinations. Only four-byte PC32, PLT32
and GOTPCREL operands from .rela.text are masked. Relative GOT entries
and unwind PLT are resolved. CFI agrees after excluding placement
fields and trailing DW_CFA_nop padding. All LSDA headers and call-site
tables (34, 16 and 46 bytes) agree. Each omitted field, one-bit source
change, redirected target displacement and one-byte boundary change
fails. Removing the retained vote sort produces 367 bytes for history
and 395 for difference.
Selecting the second qword for removal still gives 478 bytes but
only 327/450 agree outside relocations.

In these links insertion sort and the qword builder match outside
relocations (234/238 and 208/228 raw). In the history link fold is 593 versus
144, bulk push 2,119 versus 2,121 and large sorts 317 versus 326 and
296 versus 277. In the difference link, Difference::next (515/551 raw)
and bulk push (2,021/2,121) agree outside fields. Reserve is 117 versus
142 and the large sort is 317 versus 326. No helper credit. Nested calls, runtime bindings,
indirect callers, exact type identities and whole-ELF integration
remain unresolved. No vtable reference observed here. No gate requested.
Next isolate the tree iteration call in the copied-key fold.

## Replay

Linux x86-64 with rustc 1.95.0 (59807616e), cached locked dependencies,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. From repository root run

```sh
p=research/work-items/RE-001-node115-history-removal-sets
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$p/build.sh")
python3 -B "$p/census.py" "$tmp" >work/history-removal-sets.log
diff -u "$p/offline.log" work/history-removal-sets.log
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Static only. The [round build](../RE-001-round-22bc500/build.sh)
supplies the allocator and address type. The staged base_types library
also instantiates a u64 sort. Probe settings are ThinLTO, opt-level 3,
checked overflow, --emit-relocs and five final codegen units for key.rs
and six for row.rs, with twelve for difference.rs. Use --write to regenerate and --register followed
by make catalogue for initial registration.
