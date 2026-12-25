# RE-008 #3926 · Validator stake find_map skipping jailed users (0x543ec80)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, exclusive ends. The captured program was never run.

- Component: `consensus` (#3926). The function was on the risk-p02 part list (#3916) only because of its address,
  next to the risk liquidation finder 0x543e990.
- Claim: the complete .eh_frame FDE `0x543ec80..0x543ee47` (455 B) compares relocation-qualified with one Rust 1.95.0
  build of [src/main.rs](src/main.rs): 447/455 raw, 447/447 outside two relocation fields. Both destinations are
  checked in the target. One new window, no mismatch.
- Relocation fields are left unplaced in the object and masked; their destinations are checked, not copied.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

```sh
d=research/work-items/RE-008-i3926-unjailed-stake-find-map
python3 -B "$d/verify.py"
python3 tests/test_unjailed_stake_find_map_115.py
sha256sum -c "$d/MANIFEST.sha256"
```

`verify.py` builds the crate twice from empty Cargo homes (opt-level 3, ThinLTO, 16 codegen units, no overflow checks,
v0 symbols, saved objects; the settings of the wave-6 liquidation packet), requires both builds to be identical,
compares the function and rejects eight corruptions. `--write` refreshes `body.bin` and `records.json`.
[offline.log](offline.log) is the raw output of a plain run, captured with
`python3 -Bu "$d/verify.py" > offline.log 2>&1; echo "rc=$?" >> offline.log` (cargo output is suppressed by the script).

## What the body does

It is `<SmallMapIter<[u8; 20], u64> as Iterator>::find_map` with the closure

```rust
move |(k, v): (&Address, &u64)| {
    let item = (*k, *v);
    if set.contains(&item.0) { None } else { Some(item) }
}
```

where `set: &BTreeSet<[u8; 20]>` is the only capture (`[rdx]`).

- `SmallMapIter` is the enum of [RE-007-i3916-risk-liquidation-find-map-wave6](../RE-007-i3916-risk-liquidation-find-map-wave6/README.md):
  tag 2 is a `vec_deque::Iter` over 32-byte `([u8; 20], u64)` pairs (the second slice is swapped in when the first is
  empty); other tags call the out-of-line B-tree `Iter::next` (0x5133940, a registered sysroot monomorphization).
- `BTreeSet::contains` is inlined: 20-byte keys at node `+8`, `len` at `+0xe6`, edges at `+0xe8`, `memcmp` through
  GOT 0x64dfb50 (`GLOB_DAT memcmp`), with the sign of the result turned into an `Ordering`.
- The result is `Option<([u8; 20], u64)>`: tag at `+0`, the pair at `+8` copied as 24 bytes.
- Binding the pair first (`let item = (*k, *v)`) decides the stack layout. `Some((*k, *v))` after the test gave 438 B, and
  `let (k, v) = (*k, *v)` gave 450 B in development probes (not recorded in offline.log).

## Callers and ownership

The two direct calls at 0x5b7fcc0 and 0x5b7fdb2 are in FDE 0x5b7fca0..0x5b7fe7e, a `Vec<([u8; 20], u64)>`
`collect` of this filter (first element, allocation of four, then a loop). Its only caller is in FDE
0x595cb30..0x595e5b8, which owners.tsv attributes to `node/src/consensus/validator_set.rs:263` (strings "jailed
validators", "stakes"). The window is therefore filed under `consensus`, not `risk`.

## Scaffolding

[src/main.rs](src/main.rs) is the wave-6 liquidation crate plus `find_not_in_set`. The two liquidation finders and the
`SmallMapIter::next_slow` wrapper (stand-in for the B-tree `next`; only its call site is compared) are build context and
are not claimed by this packet.
