# RE-002-node115-data-object-windows

Target: node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Part of #11363. Static comparison only; the node is read as data and never run.

## Question

[RE-002-node115-data-objects](../RE-002-node115-data-objects/README.md) found data objects that rebuilt harnesses
reproduce, but kept only a digest of each compiled object, so none of them could be registered. Which of the
compiled `.data.rel.ro` and `.data` input sections can be kept as bytes and registered as data windows?

## Result

**404 data windows, 14,928 bytes, all in `.data.rel.ro`**, in
[research/data-windows/node115-data-object-windows.json](../../data-windows/node115-data-object-windows.json)
(ids `node115-dobjw-<address>`). `tools/byte_progress.load_coverage` reads them as 404 raw-equal windows
(run on a root that holds only this shard, see Method).

They come from 17 builds: `alt-action-deserializers-harness+releases`, `alt-action-deserializers-harness`, `alt-top-state-trackers-harness+releases`, `alt-top-state-trackers-harness`, `i3929-h2-tracing-log-census-harness+releases`, `i3929-h2-tracing-log-census-harness`, `node115-deps-wave-operations+releases`, `node115-deps-wave-operations`, `node115-deps-wave-requests+releases`, `node115-deps-wave-requests`, `node115-elf-json-small-map+releases`, `node115-elf-json-small-map`, `node115-thinlto-std-vendor-census-sv2+releases`, `node115-thinlto-std-vendor-census-sv2`, `node115-vendor-census-build1`, `node115-vendor-census-build2+releases`, `node115-vendor-census-build2`. The captures kept 12,251 equal sections. Left out:

- 11,732 sections (419,059 bytes) that overlap a data window of another packet. While this
  packet waited for a build box, other packets registered most of the same objects from the same kind of
  builds (for example `RE-002-i11363-data-objects-harnesses-w1`, the k256 `GEN_LOOKUP_TABLE` and the std `.data`
  statics). A first run on 2026-12-23 kept 1,591 sections (89,019 bytes); a second, 1,662 (56,306 bytes); this
  run, against main 2c8072f821, keeps what is still free;
- 115 sections (6,624 bytes) made only of pointer slots, which the data-window format cannot compare.

| Dependency tag | Windows | Bytes |
| --- | ---: | ---: |
| - | 6 | 1,152 |
| rust-alloc | 6 | 144 |
| rust-core | 13 | 432 |
| socket2 | 1 | 24 |
| vendored-crates | 378 | 13,176 |

`-` is first-party. The largest window is 880 bytes at 0x643a9e0 (`.data.rel.ro..Lanon.441955d17246fb5bb4a9e91bdb6d917d.206`).
By consumer component: foundation 395, dex-registry 3, evm 3, action-wire 2, info-api 1.

## Method

1. [capture.py](capture.py) is a drop-in replacement for `../RE-002-node115-data-objects/compare.py`. It runs it
   unchanged and also keeps, for every whole non-merge data input section that compare.py placed in node
   `.data.rel.ro` or `.data` with verdict `equal`, the compiled bytes, the relocations with their resolved targets,
   and the node addresses of the compiled functions through which the comparison reached it. A provisional
   `equal` inside a reference cycle is dropped unless compare.py's final range verdict is `equal`.
2. The builds are those of [RE-002-node115-data-locations](../RE-002-node115-data-locations/README.md):
   `rebuild.py` with `DLOC_COMPARE` pointing at capture.py, on Linux x86-64 (rustc 1.95.0, 3 jobs), committed
   harness locks and the release variants. Build lines are in [offline.log](offline.log).
3. [register.py](register.py) checks every section again without compare.py: the compiled bytes equal the
   node bytes without mask; all relocations are R_X86_64_64; their offsets are exactly the node `.rela.dyn`
   slots in the extent, all R_X86_64_RELATIVE; a string slot taken from a merge section has the same text at the
   node addend. It then drops sections that overlap another packet's data window or each other.
4. Component: the lowest registered code window among the consumers. Sections reached only from functions
   without a registered window are dropped (none in this run). Dependency: a std or `z_vendor`/`z_forks` path in
   a slot string; else the crate of a vtable method (or drop glue) symbol, if it is core, alloc, std or a
   vendored crate of #115; else the consumer window's tag. This names a consumer, not exclusive ownership.
5. `--write` writes [sections.bin](sections.bin) (the compiled bytes, in address order), [records.json](records.json)
   (per window: extent, build, object, input section, consumer window, slots with node addends and names) and the
   shard, and pins both evidence files in `research/data-windows.json`. It then runs
   `byte_progress.load_coverage` on a scratch root of hard links holding only this shard and its inputs.

Slot addends are node values; they are pointer targets, not window bytes, and compare.py checked each one to
hold the compiled target (an equal function body or an equal data object). No window byte comes from the node.

## Reproduce

```
python3 research/work-items/RE-002-node115-data-locations/rebuild.py TAG...   # with DLOC_COMPARE=.../capture.py
python3 research/work-items/RE-002-node115-data-object-windows/register.py --write
python3 -m unittest tests.test_node115_data_object_windows
```

## Limits and next steps

17 builds are captured. `alt-trading-state-json-decoders-harness` did not resolve in the sparse build tree (a path
dependency, allocator-api2, lives in a packet that was not checked out), and the build.py harnesses of the
data-objects packet (exchange-book records, spot-evm outcome, evm decoders, action serializers, constants CGU
order, oracle HIP-3 template, rmp readers, deps-wave content, dex-registry batch 9, vote trackers) failed in the
first pass because `work/dobj` did not exist; `gain.py`-style accounting against main put their remaining gain
at about 12 KB before other packets registered more. Typeinfo objects and vtables with `__cxa_pure_virtual` or
libstdc++ typeinfo pointers carry named R_X86_64_64 relocations, which the data-window format does not accept.
