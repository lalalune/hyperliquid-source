# RE-005 · TaggedSerializer::serialize_struct (serde_json compact writer)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

### Result

Two 467-byte #115 functions match a rustc 1.95.0 candidate outside relocation fields:

| #115 extent | Bytes | Raw-equal | Relocation bytes | Equal outside relocations | CFI | LSDA |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `0x5115e30..0x5116003` | 467 | 426 | 44 | 423/423 | 15 rows equal | none |
| `0x26101a0..0x2610373` | 467 | 423 | 44 | 423/423 | 15 rows equal | none |

The function is `<serde::__private::ser::TaggedSerializer<&mut serde_json::Serializer<&mut Vec<u8>>> as Serializer>::serialize_struct`
(serde 1.0.229, serde_json 1.0.154, CompactFormatter). serde calls it when a newtype variant of an
internally tagged enum (`##[serde(tag = "type")]`) wraps a struct. It checks `len + 1` for overflow
(serde/src/private/ser.rs line 293 column 67), compares the struct name with `$serde_json::private::RawValue`,
writes `{` and then the tag entry. The action-wire windows call 0x5115e30 from 81 call sites. 0x26101a0 is a
second copy in another ThinLTO module.

### Relocation destinations (from `offline.log`)

Observed for both copies: the RawValue token constants (16 bytes each) are equal; the memcpy GOT slot (GLOB_DAT);
`serde_json::Error::syntax` and `core::panicking::panic_const::panic_const_add_overflow` GOT slots resolve to
0x5c54800 and 0x1681da0, and the candidate bodies of those callees are equal there outside relocations; the
panic Location has equal line and column, and the same crate-relative file `serde/src/private/ser.rs`. #115 uses
`/home/ubuntu/hl/code_Mainnet/z_vendor/serde/...` where the candidate uses the cargo registry path.

Not proven here:
- `SerializeMap::serialize_entry` destinations: 0x509a2b0 (copy 1) is a registered window
  (`node115-w4-thinlto-vendored-crates-509a2b0`, same mangled path). 0x25b5d60 (copy 2, 522 B) is unregistered. The
  candidate's own `serialize_entry` is 264 B: in #115, `serialize_str` is inlined into it and
  `format_escaped_str_contents` (0x50a3510, 552 B, 799 call sites) stays out of line.
- `RawVecInner::reserve::do_reserve_and_handle` destinations 0x5963a10 and 0x231e050 are registered windows
  (`node115-coll-w12-*`, same mangled path). The candidate copy is 127 B and the target is 142 B.

So the bytes in the relocation fields are qualified (masked). The windows claim equality outside them.

### Inference: why the candidate has this shape

- #115 passes the element layout (`ecx=1, r8d=1`) to `do_reserve_and_handle`. A candidate that only grows
  `Vec<u8>` constant-folds it. `Vec<u64>` and `Vec<[u32; 3]>` reserves in `main` keep the layout live.
- #115 calls `serialize_entry` and ignores its result. LLVM proved that the result is always `Ok`, which needs
  `serialize_entry` in the same module as `serialize_struct`. The 16-CGU candidate places them in different
  CGUs (474 B, with a result check). `codegen-units = 2` merges them. At 1 CGU, IPSCCP folds the name and length
  arguments (211 B).
- Struct variants in the same enums give the tag `serialize_entry` enough callers that it is not inlined. The
  ``reeMap<String, u64>`, `char` and `collect_str` fields give `format_escaped_str_contents` more than one caller.

This is a compiler-partition emulation. #115's own crate layout is unknown.

### Negative results

- The PrettyFormatter copies 0x5116100 and 0x260fcc0 (784 B each, instruction-identical twins) do **not** match.
  The candidate's pretty copy is 506 B (99/182 normalized instructions equal, from `offline.log`). #115 inlines
  `begin_string`/`end_string` around `format_escaped_str_contents` there.
- Other CGU counts were tried in scratch builds: 3, 4, 5, 6, 8, 12, 16 and 32 give 474/513 B, 1 gives 211/555 B.
  These are exploration notes and are not part of `offline.log`.

### Replay

Static only. Use Rust 1.95.0 and the cached crates pinned in `candidate/Cargo.lock`:

```sh
python3 research/work-items/RE-005-node115-tagged-serializer-struct/check.py
python3 research/work-items/RE-005-node115-tagged-serializer-struct/check.py --write
```

The first command prints the proof. The second also rewrites `records.json` and `bodies.bin`.

Files: `candidate/` (MIT stand-in crate), `check.py`, `records.json` (per-function records, relocations,
destinations), `bodies.bin` (candidate bytes), `offline.log` (output of the last run) and `MANIFEST.sha256`.
