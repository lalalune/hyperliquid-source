# RE-007 L1Map values: saturating u64 sum (five copies), issue 3920

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent Rust under MIT, built with rustc 1.95.0.

## Result

The probe reproduces all five 354-byte FDEs of shape `394236331a`. Each one has 350 raw equal bytes and one
4-byte call field (the B-tree iterator step). These are relocation-qualified matches. verify.py flips every
unmasked byte and checks that each flip is rejected.

| window | value layout | tree step | caller | component |
|---|---|---|---|---|
| 0x294ab40..0x294aca2 | 24-byte key, 32-byte value, summed u64 at value+24 | 0x2385b20 | 0x2d35c3c in 0x2d35a80 (called from 0x2753b90, dex-registry lead) | dex-registry |
| 0x294b390..0x294b4f2 | same | 0x2385b20 | 0x2d36a1c in 0x2d36860 (foundation lead in owners.tsv) | foundation |
| 0x543d4c0..0x543d622 | same | 0x51356d0 | 0x5a1e78e in 0x5a1e320 (dex-registry lead) | dex-registry |
| 0x543d630..0x543d792 | same | 0x51356d0 | 0x5a1dc3e in 0x5a1d7d0 (dex-registry lead) | dex-registry |
| 0x294b500..0x294b662 | u64 key, 24-byte value, summed u64 at value+16 | 0x2388be0 | 0x2a8719a in 0x2a84e60 (loads l1/src/dex_registry/clearinghouses.rs:11:29) | dex-registry |

Each function has exactly one direct caller (callers.py in offline.log). Owners: the 0x294b500 caller loads a
`l1/src/dex_registry/clearinghouses.rs` Location. The other callers load only `base/src/l1_map/entry.rs:64:17`
(an inlined L1Map entry) or no Location at all (locations.py). For those, the component follows the owner table
and the caller chain. These attributions are leads, not proofs. The 0x294ab40 row in owners.tsv says "risk"
because of one inventory, but its only caller chain leads to the dex-registry function 0x2753b90.

## What the code is

```rust
map.iter().map(|(_, v)| v.amount).fold(init, |sum, n| {
    let (next, overflow) = sum.overflowing_add(n);
    if overflow { sum.saturating_add(n) } else { next }
})
```

Here `map` is the hybrid node `L1Map`, a VecDeque of rows while small and a BTreeMap when large (same
definition as `src/node115-base/src/l1_map.rs`). Its iterator is an enum: tag 2 is the deque arm. The
out-of-line function in #115 is the fold of `Map<l1_map::Iter, F>`. It copies the 0x48-byte iterator into its
own frame, folds the deque arm in a tight loop that crosses the wrap point of the ring, and calls the B-tree step
for the tree arm. In the probe, `sum_values` is the never-inlined function that holds this body. The key and
value types are layout stand-ins: only their sizes and the offset of the summed field are known.

The overflow idiom is the one in `src/node115-consensus/src/proposer/history.rs` and
RE-008-node115-validator-weight-folds. It leaves two `cmovb` on the same carry (`mov rdx,rbx; cmovb rdx,rax;
cmovb rbx,rdx`). All plain spellings fold to one `cmovb`: `saturating_add`, `checked_add().unwrap_or(MAX)`,
`overflowing_add` with a select, `Saturating`, an `Option` accumulator and a cold-path match. That survey was
done in a scratch lab and is not logged here. The `plain_sat` control below is the logged negative.

## Build device (disclosed)

`probe/Cargo.toml` uses opt-level 3, overflow checks, codegen-units 16 and **lto = "off"**. With
`lto = "thin"` the B-tree step is imported and inlined, and the function becomes 654 bytes (0x28e; last
command in offline.log). In #115 the step is an out-of-line call to a shared 552/532-byte instance. lto off
reproduces that call. We do not claim that #115 itself was built without LTO: the step stays out of line there
for unit-placement reasons not modelled here. The `first_two_*` functions are extra B-tree users, a build
device.

## Controls (offline.log)

- `--cfg plain_sat` (`sum.saturating_add(n)`): 347 bytes against 354.
- `--cfg direct_iter` (fold the L1Map iterator itself, with no Map adapter and so no iterator copy): 287 bytes.

The windows for 0x543d4c0 and 0x543d630 have the same bytes as the 0x294ab40 body. verify.py chooses among
identical bodies by symbol name, so their `probe_symbol` names the tree step of the KeyA instance. The decoded
`target` of each call field is the #115 value (0x51356d0).

## Reproduce

```sh
d=research/work-items/RE-007-i3920-l1map-saturating-fold
(cd $d && sha256sum -c MANIFEST.sha256)
python3 $d/verify.py
python3 $d/verify.py --rebuild
```

The first verify.py call checks the committed bodies and relocation fields. `--rebuild` recompiles the probe and
both controls.

Not claimed: the real key/value types, the callers, or the B-tree step instances.
