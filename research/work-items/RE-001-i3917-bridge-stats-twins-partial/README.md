# RE-001 i3917 bridge: bridge2.rs:477 stats twins (partial, narrows)

Issue #3917 (bridge). Target node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Status: **partial**. No window is registered or matched by this packet. It
narrows the two unregistered bridge FDEs `0x5afedf0..0x5aff7bd` and
`0x5aff7c0..0x5b0018d` (2,509 B each) to one generic source function and
records a source model that reproduces 354 of 518 instructions.

## Observations (binary, `verify.py` writes `twins.json`)

1. Both FDEs are 2,509 B and 518 instructions. Instruction shapes are
   identical. 60 bytes differ: 97 instructions differ only in rip-relative or
   branch/call displacements, and 5 differ in a field offset of the 4th
   argument (`rcx`): `0x14e0/0x14e8/0x14f0/0x1510/0x1518` in `0x5afedf0`
   versus `0x970/0x978/0x980/0x9a0/0x9a8` in `0x5aff7c0`. Nothing else differs.
2. Direct callees are equal in order except the first call:
   `0x4de2a50` (A) versus `0x4de15e0` (B).
3. The `Location` passed to `0x53758a0` (`0x64bc8a8`) decodes through
   `.rela.dyn` to `l1/src/bridge2.rs:477:60`. The bounds-check panic Location
   `0x649e930` decodes to `z_vendor/indexmap/src/map.rs:820:30`, which is the
   `get_mut` index line of indexmap 2.10.0 (2.7.1 has it at 774).
4. The IndexMap hasher callee `0x4ef4560` (363 B) contains exactly one call,
   so the key type hashes with one write: fixed-hash `H160` (`state.write(&self.0)`),
   not `[u8; 20]` (length prefix plus bytes, two writes).

## Inferences (source model in `probe/probe.rs`)

- One generic function, instantiated for two context types; the IndexMap
  `IndexMap<H160, V>` (entries `0x60` B, key at `+0x48`, `V` field at bucket
  `+0x10`) sits at `ctx+0x14d8` in one and `ctx+0x968` in the other. The
  differing first callee is a sibling monomorph of the same type parameter.
- Body: prune a `BTreeMap<H160, Stats>` at `self+0x180` against the full set
  `*arg.0`; loop on an iterator at `self+0x60` (`Option<(Ts, Big)>`, `None`
  is niche tag 6 in `Big`); call a `#[track_caller]` method on `self+0x18`
  returning `Option<BTreeSet<H160>>`; store `ts` (12 B) to `self+0x1d8`; for
  each signer decrement a `u64` of the IndexMap value by 2 (saturating); for
  each member of the full set bump `total`, and either bump `signed` and clear
  the 12-byte field or set it to `ts` when it is zero; drop the signer set.
- The behaviour reads as validator signing statistics on the bridge vote
  path. The names in the probe are placeholders.

## Probe result (`probe.py`, see `offline.log`)

Rust 1.95.0 (commit 59807616e, the same commit as the `/rustc/59807616...`
paths in the target Locations), ThinLTO, `codegen-units = 5`, tikv-jemallocator 0.6.0,
primitive-types 0.12.2, vendored indexmap 2.10.0 / hashbrown 0.15.4 from
`src/node115-risk-spot-hold-release/vendor`. After masking displacements:
target 518 instructions, probe 508, 354 matched (LCS), callee set equal to
the target set (hash, find, entry, or_default, dying_next, BTreeMap drop on
unwind, `_Unwind_Resume`).

Steering used, stated plainly: `entry` and `or_default` go through
`#[inline(never)]` wrappers with the same call shape; the signer set is
dropped with `drop(signers.into_iter())`; extra functions exist only to
change inlining. These are harness devices, not claims about the source.

## Unknowns

- Remaining differences are register allocation and spill slots, plus one
  loop-entry form: the probe merges the BTreeSet `Iter` and `IntoIter`
  lengths (`cmove`), the target does not. Likely CGU/ThinLTO-import context.
- Real names of the context types, `Stats`, the 12-byte `Ts`, and callees
  `0x4de2a50`, `0x57f2610`, `0x53758a0`.

## Reproduce

```sh
p=research/work-items/RE-001-i3917-bridge-stats-twins-partial
python3 -B "$p/verify.py"
python3 -B "$p/probe.py"
```

`probe.py` needs `cargo +1.95.0` and the locked crates.
