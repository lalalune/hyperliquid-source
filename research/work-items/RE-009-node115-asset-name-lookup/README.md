# RE-009-node115-asset-name-lookup

Node #115 function 0x3915c40..0x3915ce6 (166 B) rebuilt from Rust source with rustc 1.95.0 (ThinLTO,
jemalloc global allocator, as in the other RE-009 harnesses). The rebuilt body equals #115 outside its 3
relocation fields (raw equal 154 B, masked 12 B), and all 3 relocation destinations are bound
(jemalloc malloc and raw_vec::handle_error through .rela.dyn RELATIVE to registered windows, memcpy
through GLOB_DAT). rebuilt.bin is the object as compiled; no field is filled from the target.

## Observations (binary)

- The only reference to 0x3915c40 is the GOT slot 0x64e9598 (.rela.dyn RELATIVE); the only code that
  reads that slot is `call` at 0x51f9e38 inside 0x51f9c70 (owner table: lead component:assets).
- Arguments: rdi = String out pointer (sret), rsi = asset id, rdx = table. It computes id / 10000
  (multiply by 0x346dc5d63886594b, shift 11) and compares it with the u64 at table+0x50, checks
  id % 10000 against the Vec length at table+0x10, and clones the String at offset 0 of the 32-byte
  entry (pointer +8, length +0x10). Every other case returns String::new() (cap 0, ptr 1, len 0).
- The length-zero clone stores a separately zeroed register (`xor ebx,ebx` at 0x3915cbc), and the
  function returns the sret pointer in rax.

## Inferences

- Source shape: `let mut out = String::new(); if id / 10000 == t.index { if let Some(e) =
  t.entries.get(id % 10000) { out = e.name.clone(); } } out`. An early `return e.name.clone()` gives
  162 B (no separate zero store); without the address being taken the sret return in rax is dropped
  (163 B). Both are in the controls below.
- Function and type names (AssetNames, Entry, name_of, index) are stand-ins. The 10000 split matches
  how asset ids are numbered per table, but which table (spot or a perp dex) is not established.
- Component: assets, from the single caller. Not proven beyond the caller attribution.

## Unknowns

- The other 56 bytes of the table between the Vec and the index, and the u64 after each name.

## Reproduce

```
d=$(bash research/work-items/RE-009-node115-asset-name-lookup/build.sh $TMPDIR/anl-out)
python3 research/work-items/RE-009-node115-asset-name-lookup/match.py --object $d
python3 research/work-items/RE-009-node115-asset-name-lookup/match.py --verify
python3 research/work-items/RE-009-node115-asset-name-lookup/controls.py $TMPDIR/anl-ctl
```

offline.log holds the commands and outputs, including the negative controls:
unmodified 166 B equal; early-return-clone 162 B, not equal; not-address-taken 163 B, not equal.
