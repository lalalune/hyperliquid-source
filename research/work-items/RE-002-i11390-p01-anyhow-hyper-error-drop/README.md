# RE-002 · drop of anyhow ErrorImpl<hyper::Error> (two windows, 454 B)

- Issue: #11390 (rust-core part p01). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and an offline Rust rebuild;
  the captured binary is not executed.
- Credit: two dependency windows (`rust-core`, component `foundation`; drop glue is tagged rust-core whatever the
  type, per the rust-core owner rule). Each body compares equal outside its relocation fields, and every field resolves
  to an equal callee, allocator import or PLT entry. No first-party credit, no gate change.

## Result

| Start | Bytes | Function in the rebuild |
|---|---:|---|
| `0x14c5450` | 227 | `core::ptr::drop_in_place::<anyhow::error::ErrorImpl<hyper::error::Error>>` |
| `0x16cf2f0` | 227 | the same compiled body; a second copy in #115 with the same callees |

The body tests the backtrace state at +8 for 2 (captured) and then drops the `LazyLock` at +0x10 through 0x1553950
(already registered by RE-001-node115-foundation-record-writer, not credited here), then frees the hyper error box
at +0x38 (0x18 bytes) after dropping its optional boxed cause. [windows.json](windows.json) holds the compared
bytes, every relocation field and its resolution; [offline.log](offline.log) holds the build and match output.

## Observations

- 0x14c5450 is referenced by the relative relocations at 0x63f9b80 and 0x63f9ba0, 0x16cf2f0 by 0x640a3b0 and
  0x640a3d0; neither has direct callers. *Inference*: the two copies come from the two hyper 0.14 trees that #115
  links (`z_forks/hyper-fork` and `z_vendor/hyper`), whose `hyper::Error` layouts agree. The body alone does not
  tell them apart, so the label says hyper 0.14 for both.
- With the probe at codegen units 16 the body is the same but the rebuilt `LazyLock` drop is 184 bytes against
  316 in #115, so the callee differs; at 1, 2, 3 and 6 units no relocation-qualified hit appears at 0x14c5450.
  Those sweep runs are in the rust-core-p01 notes and are not committed. The number of codegen units is a search
  device and says nothing about how the node's crates are split.

## Source and build

[build.sh](build.sh) copies the harness of
[RE-002-i3929-p01-hyper-fork-client](../RE-002-i3929-p01-hyper-fork-client/README.md) (crates.io hyper 0.14.16 with
the recovered node patch, hyper-tls 0.5.0, h2 0.3.26, tokio 1.53.1, prefixed jemalloc, rustc 1.95.0, ThinLTO), copies
[overlay/](overlay/) over it (adds `anyhow = "=1.0.86"`, a client that returns `anyhow::Result`, and
`anyhow::Error::from(hyper::Error)`), and builds offline with `-C save-temps` and 28 codegen units for the probe.
[pack.py](pack.py) runs the relocation matcher of `RE-002-i3929-rust-core-drop-layouts/tools` over the
post-ThinLTO probe objects and writes `bodies.bin`, `windows.json` and the shard
`research/byte-windows/rust-core-p01-anyhow-hyper-error-drop.json`.

## Reproduce

```sh
d=research/work-items/RE-002-i11390-p01-anyhow-hyper-error-drop
bash $d/build.sh work/p01-anyhow/out
python3 -B $d/pack.py work/p01-anyhow/out
(cd $d && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_node115_p01_anyhow_hyper_error_drop.py
```
