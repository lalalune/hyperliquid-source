# RE-002 · clap RandomState initialization wrapper

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Identify a [new 60-byte rust-core FnOnce method](windows.json) at
0x1668ce0 from the [locked clap build](../RE-002-node115-clap-usage-link/README.md).
The [compiler bytes](source-code.bin) match 46 bytes before relocation.
All 60 [linked bytes](linked-code.bin) match unmasked.

## Independent placement

* Two compiler units emit the same method under different aliases.
  Retain both names. Only one local 60-byte FDE lies between the
  matching aligned 19- and 78-byte compiler sections.
* The std object defines the 24-byte RandomState KEYS in .tbss.
  Two complete 60-byte witnesses at 0x1879450 and 0x1d92440
  independently agree on the signed TLS displacement of −1104
  in both instructions. Neither calls the measured local helper.
* Match the named 83-byte get_or_init_slow independently. All 13
  complete matches call the same entropy provider. Only 0x1671e70
  belongs to the local clap range. The [report](linked-comparison.json)
  preserves all candidates, aliases, helper hashes and controls.

## Verification

[Replay](rebuild.py) links the **unchanged** compiler object with
the rustc 1.95.0 bundled rust-lld. GNU as supplies unresolved
symbol definitions and segment spacing only. Retain .tdata under
section garbage collection. Match PT_TLS sizes of 2,848 and 4,480
bytes and 16-byte alignment. Verify both GOTTPOFF relaxations
and the PLT32 call against the separate Python reconstruction
at the inferred offset and again eight bytes higher.

All 12 invalid TLS inputs are rejected. The unrelaxed words,
opposite signs, preceding offsets, three individual eight-byte
perturbations and the one-byte shift all fail. The twelve
nonlocal helper substitutions fail with 45 combined differences.

```sh
p=research/work-items/RE-002-node115-clap-randomstate-tls-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Both offline builds reproduced all hashes. An independent byte
audit and registry collision controls passed, including identical
reintegration and rejection of ID, start and digest conflicts.
Six Wave 5 tests passed. No captured executable was run.
