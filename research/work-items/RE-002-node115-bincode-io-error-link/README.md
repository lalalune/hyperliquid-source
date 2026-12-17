# RE-002 · Standard I/O error destructor in the bincode codegen unit

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Retain the [Wave 4](../RE-001-node115-first-party-wave4-consolidation/)
ID `node115-fp-w4-1609960`, start 0x1609960, exclusive end 0x1609a31.
Classify its **209 bytes** under `rust-core`. Keep serialization as
component context and assign zero first-party credit to this method.
The same compiler body occurs under two separately authored probes.

## Earlier evidence and ownership

The [original bincode probe](../RE-005-node115-bincode-fork-cgu-100pct-identity/)
already calls the method `drop_in_place::<std::io::Error>`. It reports
189 equal bytes, five relocation fields and a relocation-qualified
match. Wave 4 records the same symbol, bytes, fields and extent at
source offset 11032. The [new comparison](linked-comparison.json)
checks and preserves both accounts, including the earlier target hash.

The [debug formatter](../RE-005-node115-bincode-fork-cgu-thinlto-matches/)
at 0x16087a0 is a separate 2,381-byte FDE. Its earlier classification
is `<&DecodeError as Debug>::fmt`. Check its Wave 4 body and all
87 relocation intervals and retain its original 2,037 raw equal bytes.
At offsets 728 and 768 it loads the field names `inner` and
`additional` with lengths 5 and 10. They occur in that order in the
probe's Io variant. At offset 735 a RIP-relative LEA selects the
vtable for the first field at 0x64032c8. The vtable has size and
alignment 8, a formatter pointer at +24 and a relative relocation
to 0x1609960 at +0. This is an indirect reference. It identifies the
destructor's role without establishing execution. The formatter
receives no new credit.

## Independent binding and controls

Exclude the measured interval from placement. Use the
[external slots](../RE-002-node115-thinlto-external-slots-link/)
for four GOTPCREL references to `_rjem_sdallocx` at offsets 107, 134,
181 and 197 and one PLT32 reference to `_Unwind_Resume` at offset 205.
Both original probe builds supply the same compiler symbol in section
41. [Wave 5](../RE-002-node115-thinlto-wave5-census/) w5_serde_http
units 07 and 15 also produce the same 209 input bytes and all five
references. There are 33 further disjoint 209-byte FDE matches with
these bindings. Their existence further limits ownership inference.

All **209 of 209 bytes** agree unmasked after linking. The original
probe reproduces the CIE, 88-byte FDE and 16-byte exception table.
Both Wave 5 copies have 84-byte FDEs. The comparison retains the
different length and four missing trailing DW_CFA_nop bytes. No
padding was inserted. Perturbing each destination by eight gives
five differences in five trials. All 37 alternate bindings fail with
127 differences. Shifting the start or perturbing each individual
source byte fails comparison or invalidates a relocation.

## Replay blocker observed

The [offline log](offline.log) records a pre-integration failure in
the original CGU verifier at SHA-256
`a2b7d6212080143f49a58b1bbfacf184e109779bcd77d2b28e78f631c86792e7`.
Its `check_disjointness` accepts the historical record. Passing the
same ID, target hash and extent in memory with the linked source and
`dependency=rust-core` fails the unconditional dependency-overlap
check. The two descriptions must retain a single interval in the
registry. A replay exception for that same verified record is needed
to keep the prior CGU audit usable after reclassification.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0 with the Wave 5 lock,
the original probe's tikv-jemallocator 0.6.0 dependencies and the
[external slots](../RE-002-node115-thinlto-external-slots-link/)
OpenSSL headers available offline.

```sh
set -e
p=research/work-items/RE-002-node115-bincode-io-error-link
d=$(mktemp -d)
export OPENSSL_DIR="$PWD/work/w4/openssl59/usr" CARGO_BUILD_JOBS=2
python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d/x86_64-unknown-linux-gnu/release/deps" \
  --bincode "$d/bincode/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The original probe generates its manifest and has no historical
transitive lock. Its two Rust sources and compiler recipe are checked
by hash. The offline log records two clean bincode builds, the prior
CGU self-tests and both paired Wave 5 comparisons. No probe or captured
binary was executed. Other serialization methods, their authorship,
complete data layout and whole-ELF equivalence remain open.
