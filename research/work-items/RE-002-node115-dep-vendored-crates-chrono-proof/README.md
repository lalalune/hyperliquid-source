# RE-002 #3929 · Chrono source discrimination and date cutoff in #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `84def82733afe92191af3414a7ad7e3c440596e8`. Static only.

## Observations

The vendor inventory's 19 source paths and the build provenance count and
first offset agree with .rodata. Neither pins a version. The two existing
node115-ovf-vendor windows at 0x162a160 and 0x162ab10 name both releases.
Both builds reproduce 260/292 and 256/296 bytes respectively. All differences
fall in 18 four-byte fields identified by the rebuilt ELF objects.

* NaiveDateTime::checked_sub_signed at 0x162a160 distinguishes the releases.
  Follow the object Location relocations and the node RELATIVE pointers.
  At +0x100 and +0x11a the node records time_delta.rs 475:27 and 473:26.
  Published 0.4.38 agrees. Published 0.4.41 emits 500:27 and 498:26.
  The third location, naive/time/mod.rs 670:16, agrees in both.
* IsoWeek::from_yof at 0x162ab10 matches both releases at four locations
  and both references to the same 400-byte table. Each of the six formatter
  FDEs in the deps-wave-chrono study calls this function at four offsets.
* Across both bodies the other nine fields reach GOT slots. Check their
  RELATIVE addends against complete catalogued FDE hashes and the two
  arithmetic helper labels or four overflow messages. The verifier decodes
  each selected caller and callee extent using the indexed FDE and checks
  the actual PC-relative start, range and local direct jump boundaries.
* FDE 0x2bdf8f0 calls checked_sub_signed through 0x64e1270 at five observed
  sites. At 0x2be3e33 the return area starts at rsp+0x130. A zero first
  word or signed value <= 0xf64019 clears the word at rsp+0x60. Otherwise
  the caller copies all 12 bytes there. Both compiled date probes give
  signed >= 0xf6401a for inclusion of 1970-01-01 and >= 0xf6401b for strict
  exclusion. The observed comparison therefore includes the epoch date.
  The control changes the call displacement in memory to the valid ISO
  week slot, verifies that edge, and requires rejection as subtraction.

## Interpretation and limits

The subtraction site supports 0.4.38 over unmodified 0.4.41 with original
line numbering. Other releases or a private fork remain possible. Only the
src-relative file suffix, line and column are compared for Locations.
These are semantic checks of relocation destinations, without reproducing
link layout, indirect helper internals, full CFG reachability, the actual
Cargo feature graph or private caller intent. The date interpretation
assumes valid Chrono values. No new byte credit, registration or gate.

## Offline replay

Use Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU ar and rustc 1.95.0.
The MIT/Apache-2.0 Chrono releases come from
`https://static.crates.io/crates/chrono/chrono-VERSION.crate`. Stage both
under work/ with those filenames. SHA-256 pins are in verify.py and the log.
Cache num-traits 0.2.19 and autocfg 1.5.2 per Cargo.lock.in. The verifier
instantiates both templates under temporary work/ directories with only
the Chrono version changed. Cargo uses std without default features,
release overflow checks, two jobs and offline locked resolution. The
0.4.38 build emits a nonfatal unexpected cfg warning for bench.
The log captures verifier stdout. From the repository root run

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-chrono-proof
make doctor
make verify
python3 -B "$p/verify.py" >work/chrono-replay.log
cmp "$p/offline.log" work/chrono-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
