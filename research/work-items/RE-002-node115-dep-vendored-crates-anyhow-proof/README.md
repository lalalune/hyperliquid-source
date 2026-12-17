# RE-002 #3929 · anyhow Display in Linux x86-64 node #115

Foundation / vendored-crates. Static target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial replay at `18f4691b7180dcc962889c0f3e962ed9080127b3`.
Only this packet changes. No captured code ran.

## Evidence

- Change types: non-ui
- Test results: From the checkout root on Linux AMD64, run the commands below.
  The [offline log](offline.log) records both builds and the rejected inputs.
- Proof of change: Coordinator candidate for existing vendor-census window
  `node115-vendor-1456ae0`, [0x1456ae0,0x1456c12). Reproduced the catalogue's
  270/306 raw bytes and resolved nine fields for 306/306 after placement
  (+36 equal bytes, zero new extent). The already registered RE-012-i3911
  caller [0x1457050,0x1457058) goes from 4/8 in our objects to 8/8 linked.
  Count it zero additional times. No masks or copied target operands.
- Runtime logs: [RE-002 static replay](offline.log). Each build rejects a
  one-bit corruption at +0x54 pointing one byte past the intended GOT slot.

```sh
d=research/work-items/RE-002-node115-dep-vendored-crates-anyhow-proof
python3 "$d/verify.py" > work/anyhow-replay.log
cmp "$d/offline.log" work/anyhow-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Requires the existing work/index/node-115-fde.tsv, GNU ar, rustc +1.95.0,
Python with Capstone and pyelftools (versions in log). The verifier invokes
rustc directly with -O, 16 codegen units, std, edition 2018 plus std_backtrace
for 1.0.86 and edition 2021 for 1.0.104. Paths are remapped to the observed
prefix for Location comparison. These are replay choices. The verifier pins
each checked-in src tree by hashing sorted relative Rust paths, NUL and the
binary file digest. The input crates retain MIT/Apache-2.0 terms.

## Observations and interpretation

RE-002-node115-vendor-inventory lists error.rs and fmt.rs, no anyhow fork
directory. RE-002-build-provenance reports two directory occurrences starting
at file offset 0x4325a9. Both leave version null. The verifier checks those
records and follows ELF RELATIVE pointers into the two paths. The adjacent
debug FDE references fmt.rs:54:31 and error.rs:939:14 directly at 0x145698d
and 0x1456a45. A third Location contains fmt.rs:60:27.

The src/node115-base path dependency and lock select 1.0.86. Its compiled
Location records reproduce all three coordinates. The RE-015 batch-10 harness
lock selects 1.0.104. Its two fmt coordinates agree but its backtrace capture
expect is at 972:14. This disfavors that exact newer layout under these flags.
Both produce identical linked Display code. The vendor census also reported a
1.0.97 tie, which this run did not rebuild. No archive authentication, unique
version, exclusion of local edits, original Cargo graph or private build flags
follow. Both standalone debug bodies are 951 bytes versus 1073 in the ELF.

The index supplies candidate addresses. The verifier decodes .eh_frame
PC-relative signed starts and ranges under the pinned CIEs and walks direct
branches with calls falling through for the two compared FDEs. The caller
dereferences RDI and tail-jumps at 0x1457053. Display calls through slot +8,
formats the first error and tests bit 7 at formatter offset 18 after success.
The alternate path follows slot +0x30 and formats causes with a colon and
space. The source explains those slots as error access and source traversal.
Concrete dynamic recipients and their behavior remain open.

## Placement

For each ELF object relocation write S + A - P as signed little-endian i32
(A = -4). PLT32 binds the wrapper to the display FDE. For PC32 the two
compiled reference formatters equal the same 16-byte dispatch body referenced
at debug+0x45. The plain template comes from debug+0x58. The cause template
uses the start of .rodata, checking all five object bytes. This is a placement
hypothesis, not a uniqueness claim. GOTPCREL uses the slot at debug+0x64,
whose RELATIVE addend identifies 0x1680500, the 448-byte core::fmt::write
window from RE-002-node115-std-census. Its target hash is checked, with no
new sysroot rebuild claimed. These bindings use evidence outside both tested
bodies. No unresolved static fields remain there. Whole-image linking,
unwind equivalence and runtime behavior remain untested.
