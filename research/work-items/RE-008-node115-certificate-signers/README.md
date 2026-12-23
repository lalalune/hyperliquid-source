# RE-008 #3926 · Which signers enter the certificate set?

Consensus, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c950e84a5c. Static partial identity evidence. All coordinates
are ELF virtual addresses and ends are exclusive.

## Observations

The [quorum certificate check](../RE-008-node115-consensus-identity-batch-14/README.md)
passes the certificate base at 0x595f8c7. The
[timeout check](../RE-008-node115-consensus-identity-batch-24/README.md)
passes its signature map at certificate+104 at 0x59603d4. Each caller
supplies the stake lookup result and tests the returned byte for 0x2e.

Both collectors distinguish a ring from a tree by negating the capacity
word and testing overflow. The ring strides are 96 and 104 bytes. Tree
steps go to 0x513b200 and 0x51354a0 respectively. The membership check
uses a 20-byte copy of each key. Tree lookup compares 20 bytes through
the memcmp slot at 0x64dfb50. Ring lookup calls the same binary search
at 0x57f54e0 from both collectors. At 0x4e0055b the failure path copies
the original address into result bytes 1 through 20 and sets byte 0 to
0x2c. The success path rebuilds the iterator, calls 0x53492e0 or
0x53499d0 and writes 0x2e. Empty signature input reaches collection.
A missing stake entry returns before collection. Weight and signature
validity are separate checks.

## Implementation

[collect.rs](collect.rs) looks for the first missing key by value and
collects copied keys into a BTreeSet after that search exhausts. This
tests membership, so a present zero weight passes this stage. The
Validator newtype models the stake key separately. [model.py](model.py)
adapts a manifest-checked MIT batch 14 probe in an ignored directory.
It permits the compiler to choose the tree step boundary and exposes
the collector to preserve the return ABI. A compile-time option adds
the timeout round to the value layout. Only the initial map in the
input view is used. Other batch 14 users provide code generation context.
Their QC fields and validation bodies are outside the timeout claim.
Names, field meanings and the choice of Rust wrappers are inferences.

## Comparison

| Whole FDE | Raw equal | Outside RELA | Placed |
|---|---:|---:|---:|
| QC 0x4e00160..0x4e00690 | 1306/1328 | 1300/1300 | 1328/1328 |
| Timeout 0x4dffc40..0x4e00154 | 1278/1300 | 1272/1272 | 1300/1300 |
| QC tree step 0x513b200..0x513b41a | 522/538 | 522/522 | 538/538 |
| Timeout tree step 0x51354a0..0x51356c8 | 536/552 | 536/536 | 552/552 |
| Shared ring search 0x57f54e0..0x57f56ab | 444/459 | 439/439 | 459/459 |
| Existing QC caller 0x595f880..0x595fd17 | 1140/1175 | 1135/1135 | 1175/1175 |

Six relocation-qualified, zero raw-equal and zero unmatched within
the table. Only the first two are new. The QC build also reproduces the existing
[batch 13 caller](../RE-008-node115-consensus-identity-batch-13/README.md)
with a PLT32 edge to this collector and the same concrete tree step
in both functions. Its four slot targets are checked. The other
caller edges are bound by role and address. The generated tree cleanup
step is a separate gap. The two builds of each layout
give the same records and the same ring search across layouts. The
cloned_keys control gives 1330 bytes for the QC collector.

[census.py](census.py) follows each object relocation to its definition
or external symbol. The only masks are four-byte PLT32 calls, PC32
Location references and GOTPCREL loads with addend -4. [Records](census.json)
list each field and endpoint and index [unmodified object bodies](bodies.bin).
The checker validates the dynamic slots, both navigate.rs Locations,
S + A - P placement, CIE bytes excluding the personality displacement,
FDE range, augmentation length, CFI excluding zero padding, and LSDA
bytes when present. Record links and relocated starts and LSDA pointers
are excluded. The two collectors have no LSDA, other external data
loads or virtual calls. Truncation, extension and 5352 single low-bit
mutations all fail. [Offline log](offline.log) preserves calls, raw
differences, variant hashes and the two set builder mismatches.

## Reproduce

Linux x86-64, Python 3.12, pyelftools and rustc 1.95.0. [build.sh](build.sh)
uses the sysroot and batch 14 hardfork rlib. Four codegen units,
ThinLTO, opt-level 3, checked overflow, PIE and inline threshold 150.
Only object emission, without captured or probe execution. Since 2026-12-23 build.sh also passes
`--remap-path-prefix=<sysroot>/lib/rustlib/src/rust=/rustc/<commit>`: with the rust-src component installed, rustc
otherwise writes the local path of inlined std code into panic `Location`s and census.py stops (logged in offline.log).

```sh
d=research/work-items/RE-008-node115-certificate-signers
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/certificate-signers.log
cmp "$d/offline.log" work/certificate-signers.log
objdump -d -Mintel --start-address=0x4dffc40 --stop-address=0x4e00690 artifacts/node/115/hl-node
```

## Remaining gaps

The set builders reached in these builds measure 293 against 415 bytes
each. The separate 0x53492e0 comparison in 36fb4ed411 does not close
that joint-build gap. Neither collector proves signature recovery,
quorum arithmetic, a linked validator, or full component identity.
Next compare the specialization boundary for copied keys against
the 415-byte set builders in the same compilation.
