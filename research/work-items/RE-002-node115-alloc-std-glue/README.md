# RE-002 node 115: std-only alloc/core glue (a Vec<String> collector, a BTreeMap drop, a driftsort, a filter)

Status: **4 windows, 1,552 B (0x153f7b0, 0x1542870, 0x4f43e70, 0x15325d0), equal outside relocation fields. Partial: the
Map::fold 0x155ca60 that 0x153f7b0 calls is not equal.**

Two rustc 1.95.0 cargo release builds (ThinLTO, `-Ccodegen-units=32` and `-Ccodegen-units=1`, prefixed jemalloc) of
a single-crate probe reproduce four complete node 115 FDEs. Exception tables are equal and every relocation operand resolves
consistently. All three are sysroot code (alloc, core): they are registered with dependency `rust-alloc` or
`rust-core` under component `foundation` and are no first-party credit. Two use layout-equivalent stand-in types:
the node's key and trait types are not established. This packet closes no gate.

## Observations (from [records.json](records.json); raw commands and outputs in [offline.log](offline.log))

| Window | Bytes | Function |
| --- | ---: | --- |
| 0x153f7b0 | 330 | `Vec<String>::from_iter` (SpecFromIterNested) over `Map<btree_set::IntoIter<String>, F>` |
| 0x1542870 | 322 | `<BTreeMap<K, Box<dyn _>> as Drop>::drop`, K one byte (stand-in `BTreeMap<u8, Box<dyn Any>>`) |
| 0x15325d0 | 569 | `<Filter<SplitWhitespace, F> as Iterator>::next`, F keeps every word but `--backup-logs` (cgu1 build) |
| 0x4f43e70 | 331 | `core::slice::sort::stable::driftsort_main` for 24-byte `(u8, Box<dyn Any>)` entries (stand-in) |

- The only caller of 0x153f7b0 is 0x15b54d0, `BTreeSet<String>::from_iter`, registered by
  RE-012-node115-startup-end-height-helpers (owners.tsv: `sysroot:alloc`, rule callers-dependency).
- 0x153f7b0 hands the iterator to 0x155ca60 (686 B), a `Map::fold` that holds the closure. Read from its code: for
  each path string it builds `std::path::Components` (leading `/` test), calls `Components::next_back`, keeps a
  `Component::Normal` (tag 9), runs `core::str::from_utf8` on it, falls back to the whole path, copies the result
  into a new `String` and frees the path. The probe closure
  `Path::new(&p).file_name().and_then(|f| f.to_str()).unwrap_or(&p).to_string()` builds a 686 B fold that, in a mnemonic diff made while exploring (not part of offline.log), differs
  only in how the `from_utf8` result is tested (node: `cmp dword [rsp+0x20],1`; probe: `cmp byte [rsp+0x20],0`) and
  one `test/js` length check. control.py shows that it is rejected; it is not registered. owners.tsv gives it to
  `component:bridge`.
- control.py also shows that this single-crate probe's `BTreeSet::from_iter` is 273 B against 274 B at 0x15b54d0;
  that window keeps its registration from the RE-012 packet and is not claimed here.
- 0x1542870 calls the registered dying_next 0x153c5b0, whose only immediate node size is 0x128 (296) bytes, the
  internal-node size for one-byte keys and 16-byte values (inference: a leaf of 200 bytes plus twelve edges); the
  value is dropped through its vtable and freed with the vtable's size and alignment, as a `Box<dyn _>` is. Its call sites 0x15a54fc and 0x15a63cc are in
  unregistered first-party code (owners.tsv: `component:foundation`, rule callers-first-party).
- 0x4f43e70 was not looked for: discovery found it among the probe's functions. Its comparator in the probe is the one
  of `BTreeMap::from_iter` (sort by key); in the node only equal code is shown, and no direct caller is known
  (owners.tsv: unknown). It is on the rust-core part lists; it is registered here because it is equal.

- 0x15325d0 is called three times from 0x1534ff0, which asserts `cmd.contains("--restart-style LoopParent")` with the
  Location `base/src/production.rs:106:9` (a first-party restart command builder, not reconstructed here). The
  comparison of 13 bytes against `--backup-logs` is inlined as two 8-byte immediates in the node; the probe gets the same
  only with one codegen unit (control.py: with 32 units the function is 557 B and rejected; there the literal is loaded from memory). The function
  reads core's `char::is_whitespace` table through a GOT slot; rebuild.py checks that the slot points at 256 bytes
  equal to rustc 1.95.0 core's `WHITESPACE_MAP` (the shared resolver accepts only functions and imports there).

## Inferences

- Node #115 maps a set of path strings to their file names (or the whole string when there is none or it is not UTF-8)
  and collects them into a new `BTreeSet<String>`. The exact closure source is not established (see the fold).

## Unknowns

- The source shape that gives the node's `from_utf8` result test in 0x155ca60.
- Only the `-Ccodegen-units=32` and `-Ccodegen-units=1` builds are recorded here; other codegen-unit counts are not part
  of this evidence. The source of the restart command builder that owns the filter closure.

## Reproduce

```
python3 rebuild.py                         # replay from bodies.bin
python3 rebuild.py --build DIR --write --discover
python3 control.py DIR
```
