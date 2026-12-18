# RE-009 #3923 · Joining the initialized row ranges

How do the three Rayon bridges decide whether to retain both partitions?
Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 36eaa88b250c65a49eb2bae53d03aa0ec1da8174. One vendored-crates
comparison allocated to abci. No first-party or milestone change.

## Evidence

The [row list paths](../RE-009-abci-row-lists/README.md) reach a common
362-byte FDE at ELF VA [0x5adf9c0, 0x5adfb2a). The verifier follows
calls at 0x5b3593c, 0x5b3acac and 0x5b37acc from bridges 0x5b355d0,
0x5b3a940 and 0x5b37760 respectively. [census.json](census.json) stores
the raw call sites, FDE, relocation fields, target bindings, comparison
and unwind records. [bodies.bin](bodies.bin) is the unplaced STT_FUNC.

* At +0x14 the left count is loaded from +16. Shifting by 7 and adding
  eight times the same count scales by 136. The resulting end pointer
  is compared at +0x29 with the first word of the right descriptor.
* Equality branches to +0xe6. Two separate checked additions combine
  total lengths at +8 and initialized lengths at +16. Panic locations
  0x64bc600 and 0x64bc618 bind to Rayon consumer.rs lines 180 and 181,
  column 17. The two unwind calls at +0x152 and +0x15d use 0x5b0da90,
  the 197-byte slice cleanup already covered by the list packet.
* On inequality the left descriptor is copied unchanged. Zero right
  initialized length skips the loop. For nonzero length the inline
  cleanup uses outer stride 136 and inner stride 144 and releases
  nonempty allocations through 0x64df4a0. The [collector](../RE-009-abci-row-collect/README.md)
  subsequently checks the initialized count against the requested count.

The names and interpretation follow the independently instantiated
[vendored Rayon reducer](../../../src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0/src/iter/collect/consumer.rs).
The adjacency test uses the initialized length, so spare space at the
end of a left partition can prevent a merge even for consecutive allocations.

## Implementation and comparison

[reduce.rs](reduce.rs) exercises collection over owned, borrowed and
enumerated keys to share one reducer. It carries the same layout stand-ins
as the list packet. Two builds reproduce 338 of 362 raw bytes, 330 of
330 outside eight four-byte PC32, PLT32 or GOTPCREL fields, addend -4.
One relocation-qualified FDE among all indexed 362-byte bodies, zero
full raw matches. The helper also qualifies here with no additional
registration. CFI and LSDA match after binding the Rust personality to
0x5cad7b0. Placement checks observed destinations, including the add
overflow GOT, allocator slot and _Unwind_Resume import.

All 362 one-bit mutations fail placement. Only changes at field positions
pass masked comparison. Substituting the other panic location or a
CollectResult cleanup passes masking and fails placement. The original
four-unit list probe and a one-unit 144-byte row build each give a
362-byte reducer. Both fail outside relocation fields.

## Reproduce

From the checkout root with Python 3.12 and repository dependencies on
Linux x86-64. The [verifier](verify.py) uses the list packet's locked
offline risk probe for Rayon 1.10.0, rayon-core 1.12.1 and tikv-jemallocator.
It builds run.rs with rustc 1.95.0 LLVM 22.1.2, edition 2024, opt-level 3,
overflow checks enabled, PIE relocation model, one codegen unit,
staticlib, save-temps and ThinLTO. No captured execution.

```sh
d=research/work-items/RE-009-abci-row-reduce
rustfmt +1.95.0 --edition 2024 --check "$d/reduce.rs"
python3 -Bu "$d/verify.py" >work/row-reduce.log
cmp work/row-reduce.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) includes the controls and hashes. On the
baseline with this packet present, register with `bash "$d/register.sh"`
and `make catalogue`.

## Limits

The probe does not establish the production mapper, data fields, driver
or scheduler identity, full allocator and panic behavior, application
ownership or whole-ELF equivalence. No vtable identity is inferred.
Next compare the three 324-byte drivers while preserving both the
consumer transfer and out-of-line drain cleanup.
