RE-010 #3914: IndexMap entry(k).or_default() helper 0x4e37220 and IndexMap::entry 0x4ef4a80
=========================================================================================

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The captured node was only read, never executed. Lane l1-shared-p01 (0x4e37220 is on its part
list by address proximity; 0x4ef4a80 is on the vendored-crates part lists).

Result
------

**2 new windows, 414 bytes**, both equal to the rebuild outside their relocation fields (370 of the 370
non-relocation bytes), and every relocation field resolves to the matching #115 callee, GOT slot or panic
Location (see [offline.log](offline.log), produced by `verify.py`).

| Start | Bytes | Function | Component |
| --- | ---: | --- | --- |
| `0x4e37220` | 36 | `fn(&mut IndexMap<K, V>, K) -> &mut V { map.entry(k).or_default() }`, not inlined | assets |
| `0x4ef4a80` | 378 | indexmap 2.7.1 `IndexMap<K, V, RandomState>::entry` for the same K, V | foundation, dependency vendored-crates |

Observations
------------

* 0x4e37220 passes the map in `rdi` and the key by reference in `rsi` to `entry` (0x4ef4a80) with a
  0x30-byte result on the stack, then calls the registered `Entry::or_default` 0x582c1a0 and returns its pointer.
* 0x4ef4a80 hashes the key through the registered `IndexMap::hash` 0x4ef4560 (RandomState at map+0x38),
  which feeds SipHash one 20-byte write and no length prefix, then probes the hashbrown 0.15.2 table inline
  and compares keys at bucket offset 0x58 with a 112-byte (0x70) stride: an 80-byte value and a 20-byte key.
* The default value written by `or_default` is two empty `Vec` headers (capacity 0, dangling pointer 8) and
  zero words, 80 bytes.
* Callers: 0x4e37220 is called from 0x538cd30 and 0x5397b50 (owner table: dex-registry, inlined Location) and
  from 0x560dd90 and 0x560eb10 (assets, inlined Location), each time on the map at +0x3f0 of the caller state.
  The neighbouring helper 0x4e37170 does the same for a map at +0x968 and is registered under assets
  (RE-009-i3923-assets-indexmap-entry-or-default-115). 0x4ef4a80 has 8 direct callers in several modules.

Inferences
----------

* Key type: a 20-byte address whose `Hash` writes the raw bytes (`state.write(&self.0)`), as alloy
  `Address` does; a derived `Hash` on `[u8; 20]` would add a length prefix. The probe uses a local newtype.
* Value type: only its size (80 bytes) and its `Default` shape matter to these two functions; the probe value
  `Row` is a stand-in, and names (`row`, `Row`) are invented.
* Owner of 0x4e37220: weak. The owner table has no row for it (`unknown`); two callers are graded dex-registry
  and two assets. It is registered under assets, like its sibling 0x4e37170 on the same caller state. Move it if
  a type proves the map belongs to dex-registry.
* 0x4ef4a80 is a monomorphized upstream function (indexmap), registered with `dependency: vendored-crates`.

Build device
------------

The probe (`probe/`, rustc 1.95.0, opt-level 3, ThinLTO, overflow checks, hashbrown `inline-more`, vendored
indexmap 2.7.1, hashbrown 0.15.2, equivalent 1.0.3) adds company functions (`c_ent2`, `c_ent3`, `c_ent4`,
`c_ins`, `other`) so that `IndexMap::hash` and `Entry::or_default` stay out of line and `entry` has
several callers, as in #115. This is a build device, not a claim about the node source. `verify.py` maps the
vendor paths to the #115 `z_vendor` prefix with `--remap-path-prefix` so the panic Location file strings compare.

Reproduce
---------

    python3 research/work-items/RE-010-node115-address-row-entry/verify.py
    python3 research/work-items/RE-010-node115-address-row-entry/callers.py 4e37220 4ef4a80 4e37170

`verify.py --write` regenerates `records.json` and `body.bin` from a fresh build.
