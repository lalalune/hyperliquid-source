# RE-004 · Wei reference Debug formatter 0x43506c0 (#3918)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

0x43506c0..0x4350751 (145 B) is `<&Wei as Debug>::fmt`: it reads the
`u64` behind two references, writes the name `Wei` through the `Name` pad
adapter 0x46dd7f0, `(` and the copied value in one `write_fmt`, then `)` with
`write_str`. This packet compiles it from source and registers it: 1 window,
145 bytes, 122 raw-equal. The other 23 bytes are the six relocated fields
(three constant-data operands whose referenced bytes are equal, one direct
call, two GOT calls).

## Observations (offline.log)

* Two callers, both inside the `Option<T>` Debug instance 0x3d19370.
* Referenced text: `Wei` (length 3) and `)`.
* `owners.tsv` has no owner for it. The component is assets: `Wei` is the
  assets spot-balance newtype (`src/node115-assets/src/qtys.rs`). That
  crate derives `Debug` for it, which would not produce this body; the
  hand-written impl here is what the node bytes show.

## Reconstruction

`harness/wei.rs`: `impl Debug for Wei` writes `"{}({}"` with the name and a
copy of the value, then `")"`, as the sibling candidate of
RE-001-i11355-w15n1-wei-format (0x434eaa0, the same impl through `&Wei`) does.
`wei_ref_debug` is the blanket `Debug for &T` written out under a fixed name.

It is compiled as that packet compiles its sibling: rustc 1.95.0,
`-C opt-level=3`, one unit, no LTO, `--emit=obj`. A cargo bin with thin LTO
gives the same 145 bytes with the two `Formatter` loads scheduled earlier
(62 bytes differ; negative control in offline.log).

## Replay from the repository root

```sh
p=research/work-items/RE-004-node115-wei-ref-debug
python3 $p/run.py --build $TMPDIR/weib
python3 $p/run.py --verify --rebuild $TMPDIR/weib
python3 -B -m unittest -v tests/test_wei_ref_debug_115.py
```

No captured program is executed. No gate changes.
