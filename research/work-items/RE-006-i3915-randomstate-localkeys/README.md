# RE-006 #3915: the three open orderbook "pointer table" rows are promoted RandomState KEYS LocalKey consts

- Component: data closure of `orderbook` (issue #3915); the objects are std data (`foundation`, `rust-std`), not
  first-party. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Question: what are the `.data.rel.ro` addresses 0x641ce88, 0x64624c8 and 0x64978f0, which the
  [data inventory](../RE-006-i3915-orderbook-data-inventory/README.md) lists as open pointer tables (each read by
  3 inventoried orderbook functions)?
- Answer (identification, no window registered): each is an 8-byte object holding one pointer to an accessor of
  std `RandomState::new::KEYS` (`thread_local!` expands to a `const LocalKey { inner: __getit }`; a caller that keeps
  `LocalKey::with` out of line passes `&KEYS`, which rustc promotes into such an object). The scan finds 11 accessor
  bodies (TLS block `fs:-0x450`, state byte `+0x10`, slow-path call to a `Storage::get_or_init_slow` copy; registered
  code windows such as `node115-clap-randomstate-fnonce-1668ce0` and `node115-json-randomstate-drop-5c55420` already
  name some of them RandomState) and 6 `.data.rel.ro` words that point at one; all 6 are referenced by `lea` (2 to
  34 sites). The three orderbook rows are among them; the other three are 0x63feeb0, 0x6420040 and 0x647b330.
- Comparison: a rustc 1.95.0 probe (`HashMap::new()`, codegen-units 16, LLVM inline threshold forced low so
  `LocalKey::with` stays a call) emits one 8-byte `.data.rel.ro` section with one `R_X86_64_64` to
  `<_ as FnOnce>::call_once`, a function that relocates against `RandomState::new::KEYS::__RUST_STD_INTERNAL_VAL`,
  `get_or_init_slow` and `__tls_get_addr`. Its 8 bytes equal each node word (all zero before relocation): 6 of 6, 48 B.
- Why no data window: the whole object is one relocation word, and the registry loader (`~/bin/regcheck.py`,
  `byte_progress`) refuses data windows with no comparable non-relocation byte ("No comparable non-relocation data
  bytes"). The rows stay open in the coverage snapshot; this packet records what they are.

## Observations, inferences, unknowns

- Observation: the 6 words, their RELATIVE addends, the 11 accessor bodies and every `lea` referrer
  ([target.json](target.json), `--verify` rechecks them).
- Observation: the probe object and the callees of its pointer target ([records.json](records.json), [offline.log](offline.log)).
- Inference: the 6 accessors are copies of one std function per codegen unit; the probe flag only keeps the call out
  of line and does not change the object bytes. The probe uses general-dynamic TLS (`__tls_get_addr`), which the
  executable link of node 115 relaxes to the `fs:` form.
- Unknown: why node 115 keeps `LocalKey::with` out of line in these callers (inlining decisions of the real build).

## Reproduce

```sh
P=research/work-items/RE-006-i3915-randomstate-localkeys
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/localkeys.py --verify
python3 tools/run_tests.py --only tests/test_orderbook_randomstate_localkeys_3915_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `--scan`, `--build DIR` (new directory), `--objects DIR`, `--verify`;
[offline.log](offline.log) holds the output of all four.
