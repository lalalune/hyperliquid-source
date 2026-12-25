# RE-007 node #115 dex-registry: perp dex of a name (issue 3920)

One node #115 function, rebuilt from independent Rust source and matched outside relocation fields.

| window | bytes | raw equal | relocation |
|---|---|---|---|
| 0x446ad60..0x446aee2 perp_dex_of_name | 386 | 382 | 4 |

The 4 relocation bytes are the GOT call to Clearinghouses::get_by_name (0x446af70, already registered
by RE-007-node115-dex-registry-logic-byte-matches). The relocation operand comes from #115 and is not credited.

## Observations (offline.log)
- The rebuilt body equals #115 in 382 of 386 bytes; the other 4 are the call displacement.
- Every single-byte change outside the relocation field breaks the match.
- Control --cfg no_helper (get_by_name called directly with ?) gives 268 B; control --cfg helper_q
  (helper written with ? instead of map) gives 383 B. Neither qualifies.

## Source shape (inferred from the bytes)
- perp_dex_of_name(chs, name) -> Result<Option<u64>, L1Err>: "spot" returns Ok(None); any other name
  returns Ok(Some(pdi_of_name(chs, name)?)), where pdi_of_name = chs.get_by_name(name).map(|ch| ch.pdi)
  and pdi is the u64 at clearinghouse offset 0x50.
- #115 calls get_by_name for names whose length is not 4 and carries an inlined copy for
  length-4 names other than spot. That is LLVM call-site splitting on name.len() == 4 followed by inlining of the
  split copy. Splitting runs only before ThinLTO linking and needs the callee defined in the same codegen unit, so
  the types, get_by_name and the caller share one module (inherent methods are placed with their self type).
- The call still goes through the GOT because get_by_name is a public function of a library crate.

## Unknowns
- The real names of the caller and the helper. The names used here describe what they do.
- The L1Err stand-in (err.rs, copied from RE-007-node115-dex-registry-tracker-apply) only reproduces size,
  alignment, discriminants and an out-of-line drop; its variants are not the node's.

## Reproduce
python3 verify.py (committed bodies), python3 verify.py --rebuild (compiles the probe, needs rustc 1.95.0).
