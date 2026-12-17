# RE-008 node 115: BTreeMap::from_iter(VecDeque) callee of the validator lifecycle (0x387d5c0)

Status: **one function matched, relocation-qualified.** The complete `.text` FDE `0x387d5c0..0x387d75b` (411 bytes)
equals the post-ThinLTO object section of a rustc 1.95.0 build of `candidate.rs` outside its 9 relocation fields,
and its LSDA bytes are equal. Two of its call destinations (`0x3db7f00`, `0x36eb580`) are not matched or
registered yet. This packet does not close the staking identity gate.

## Observations (asserted by verify.py)

| Fact | Value |
| --- | --- |
| Target | `artifacts/node/115/hl-node`, SHA-256 `a6e2897c...5301` |
| FDE | `0x387d5c0..0x387d75b`, has an LSDA |
| Only rel32 caller | `0x3c3eddf`, inside `c_staking_validator_lifecycle` FDE `0x3c3d480..0x3c3f412` |
| Direct calls | `0x3db7f00` (not matched here), `0x35525a0` (`node115-rsc-35525a0`), `0x436d110` (`node115-coll-w12-436d110`), `_Unwind_Resume` PLT `0x63f0a50` |
| GOT calls | `0x64df480` -> `0x6355830` (`_rjem_malloc` window), `0x64df4a0` -> `0x635de30` (`_rjem_sdallocx` window), `0x64df490` -> `0x141e251` (`node115-reserve-failure-141e251`), `0x64e9140` -> `0x36eb580` (not matched here) |
| `0x36eb580` rel32 callers | none (reached only through GOT slot `0x64e9140`) |
| Compiled body | 411 bytes, 0 differences outside relocation fields, every relocation resolves to the destination above |
| LSDA | byte-equal, no relocations in the source `.gcc_except_table` section |
| Downstream crate | defines no `driftsort_main`; it calls the upstream instance through `R_X86_64_GOTPCREL` |
| Negative control | `control-single-crate.rs` (same code in one crate): 410 bytes, 42 differences from offset `0x163`, `driftsort_main` defined locally and called with `PLT32` |

All numbers are in [verify-output.json](verify-output.json) and [offline.log](offline.log).

## Inferences

* The body is the alloc generic `impl FromIterator<(K, V)> for BTreeMap<K, V>` with `T = VecDeque<(K, V)>`:
  it collects into a `Vec` (`0x3db7f00`), returns an empty map for length 0, sorts with insertion sort
  below 21 elements and `driftsort_main` otherwise, allocates a 0x220-byte leaf and bulk-pushes (`0x35525a0`).
* The GOT call to `driftsort_main` means the instance came from another crate. In the reproduction the
  upstream crate (`bridge.rs`, an ordinary rlib without `-Zshare-generics`) instantiates the same generic,
  and the downstream crate reuses only its `driftsort_main`, while it instantiates `from_iter` itself. The
  probable reason is that `driftsort_main` is `#[inline(never)]`, which rustc shares across crates even
  without `-Zshare-generics`. That reason is not tested here.
* K and V are layout-equivalent stand-ins (`[u8; 20]` and a 28-byte `repr(C)` value with the niche byte at
  +0x18) inferred from the machine code. In the lifecycle this is probably the conversion of a small
  VecDeque-backed map into a `BTreeMap`.

## Not established

* The node source types and the crate that owns the upstream instance.
* `0x3db7f00` (probably Vec from VecDeque IntoIter): not matched; this packet makes no measurement of it.
* `0x36eb580` (`driftsort_main`): not matched; this packet makes no measurement of it.
* The original build flags. `candidate.rs` is built as a cdylib with ThinLTO and 16 codegen units.

## Reproduction

```sh
python3 -B research/work-items/RE-008-node115-lifecycle-btreemap-from-vecdeque/verify.py
(cd research/work-items/RE-008-node115-lifecycle-btreemap-from-vecdeque && sha256sum -c MANIFEST.sha256)
```

Requires rustc 1.95.0, binutils and the pinned 115 artifact. No captured binary is executed. `--write`
regenerates `source.hex` and `records.json`; without it the script asserts both are current.
