RE-010 #3914: rayon filter_map collect wrapper 0x2bdf210 (dex-registry)
=======================================================================

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The captured node was only read, never executed. Lane l1-shared-p01 (0x2bdf210 is on its part list
by address proximity; the owner table gives it to dex-registry through its only caller).

Result
------

**1 new window, 94 bytes**: the rebuild equals #115 outside its one relocation field (90 of the 90
non-relocation bytes; 91 of 94 raw), and the call field resolves to 0x2d55d30 (see [offline.log](offline.log),
produced by `verify.py`).

| Start | Bytes | Function | Component |
| --- | ---: | --- | --- |
| `0x2bdf210` | 94 | `state.rows.par_iter().filter_map(f).collect()` into the L1Map collector, not inlined | dex-registry |

Observations
------------

* The only caller is 0x28cda4a inside 0x28cd7a0 (owner table: lead dex-registry, inlined Locations). It passes an
  out slot at rsp+0x310 and the state in rsi, and then reads the length word at out+0x18.
* The wrapper copies the byte at state+0xb9a to rsp+0xf. It stores `state+0x670`, `state+0x7c0` and `&flag`
  as a 24-byte closure environment at rsp+0x10. It then builds a 24-byte iterator at rsp+0x28 from the 16 bytes at
  state+0x970 (pointer and length of a `Vec` whose capacity is at +0x968) and a pointer to that environment, and calls
  0x2d55d30 with the out pointer in rdi. It keeps the out pointer in rbx and returns it in rax.
* 0x2d55d30 is registered as a differing-callee copy of the ReassessFees L1Map collector 0x2d55bf0
  (RE-010-node115-reassess-central). Its gather callee 0x231eb90 reads the rayon registry, calls
  `bridge_producer_consumer` 0x29fc240 and sums a linked list of vectors. That is rayon's unindexed collect path,
  so the adaptor is `filter_map` (or another unindexed one), not `map`.

Inferences
----------

* The probe ([probe/src/main.rs](probe/src/main.rs)) uses stand-in types: a `repr(C)` state that puts the four
  fields at the observed offsets, a 32-byte row, and `Out`, whose `FromParallelIterator` impl lives in the
  `outmap` crate and stands in for the L1Map collector. The closure body is also a stand-in. Only the wrapper is
  credited, and its bytes do not depend on those bodies.
* Two source details decide the bytes. The `flag` copy comes after the two field borrows
  (`let a = &s.a; let b = &s.b; let flag = s.flag;`). Otherwise the byte load is scheduled first (68 of 90 bytes).
  The collector also sits in another codegen unit, where LLVM sees only a declaration. If the definition is visible,
  LLVM reuses rax from the sret call, drops the rbx save and gives 86 bytes (codegen-units 2 and 5 in
  offline.log). The probe gets the split with `codegen-units = 4` and the wrapper in its own module.
* Whether the receiver is `&State` or `&mut State` does not change the bytes once the borrows are explicit, so
  the receiver is not determined.

Unknowns
--------

* The real element type of the Vec at state+0x968, the closure body and the state type's name.
* The collector 0x2d55d30 is not rebuilt here.

Reproduce
---------

```
python3 -B research/work-items/RE-010-node115-dex-par-collect-wrapper/verify.py   # rebuild, compare, check records
python3 -B research/work-items/RE-010-node115-dex-par-collect-wrapper/cases.py    # negative controls
```

The probe builds offline from vendored crates in src/ (rayon 1.10.0, rayon-core 1.12.1, crossbeam, either).
