# RE-006 #3915 — borrowed TWAP duration and its MessagePack callers

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9cff7675d46d0feac7e9f33dcb05b52bba156fac. Static only. MIT.
One new compiled comparison and 33 replacements preserving the prior
unplaced candidates. No acceptance gate requested.

## Evidence

The negative vault comparison in RE-001-i11355-w12n29-scalar-key-d stands.
The 99-byte ELF VA interval [0x391ac90,0x391acf3) has a different owner.
Follow the state writers at 0x38c6d60 and 0x38c7640 into 0x391a840 and
0x39195a0 respectively. In each 1,101-byte field writer the instruction at
+696 loads xmm0 from [r15+16]. Calls at 0x391ab06 and 0x3919866 lead
to the 99-byte body. Each next field call at +739 goes to 0x39199f0
(slice price). The same pair of field writers is reached from the
order serializers at 0x38c9a60 and 0x38c9340. incoming.txt records
caller FDE, direct call site and destination in image VAs. Replay checks
these 18 external incoming edges and traverses the placed destinations.
These are witnesses only, with no claim of complete indirect xrefs.

The 99-byte body tests byte [rsi+11]. A zero flag skips the key. Otherwise
it saves xmm0, writes one byte of key text, restores xmm0 and compares
rax with 2. Equality takes the same tail as the zero flag. The fallthrough
stores the error. The Rust inference is TwapSpec.duration, a Duration(f64)
newtype with key d. The other borrowed specialization at 0x2e48d40 keeps
the 126-byte form. Neither marker instantiation establishes market identity.

| Object offset | Symbol role | VA | Placement witness |
| --- | --- | --- | --- |
| 6 and 73 | serialize_f64 | 0x4199450 | both conditional tails in 0x44f9110 |
| 17 | d | 0x7a0460 | both callers reference z at 0x7a045f, next byte d |
| 44 | write_str | 0x41c6110 | call at +43 in 0x44f9110 |

This cross-check uses #115 outside the new body. The vault key has length
17 versus 1 here. The ordinary build gives a 126-byte child, rejected
on extent. Keeping serialize_f64 out of line in a scratch copy of the
MIT rmp-serde 1.3.0 dependency as in RE-010-i3925-vaults-borrowed-f64
gives 99 bytes and both 1,101-byte parents call that very object symbol.
86/99 raw bytes agree and all 99 agree after applying the four RELAs.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0 (59807616e). Use fresh work/i75/fresh-a
and fresh-b paths. No execution of generated binaries. The Rust sources
and vendored dependencies are those pinned by the sibling packets
RE-006-node115-orderbook-twap-writers (base and outlined) and
RE-006-node115-orderbook-fde-wave4 (wave). Their Cargo.lock files
are unchanged. Build twice, release ThinLTO, overflow checks on, opt-level
3. Use 32 CGUs for the named binary only (16 here gave a 661-byte owned
order instead of 970), 16 throughout wave. The compiler's partitioning
is an experimental choice. Source path or compiler differences can change
partitioning. build.sh contains the only inlining change and path edits.

```sh
p=research/work-items/RE-006-twap-duration-391ac90
bash "$p/build.sh" >work/writers-build.log 2>&1
python3 -B "$p/writers.py" >work/writers-check.log
cmp "$p/offline.log" work/writers-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_orderbook_twap_writers_115 tests.test_orderbook_fde_wave4_115
```

Use --generate to regenerate the two blobs and windows.json, --register
to apply through the shard registrar and byte_windows_io, then make
catalogue and make verify catalogue-check. The prior candidates and
their stored evidence remain intact.

## Results and limits

All 80 pairs of binary CGU objects agree. windows.json lists the 34
distinct FDEs, exclusive ends, chosen build and hashes. raw.bin follows
the same offsets as bodies.bin. 19,637/21,260 bytes agree before placement.
All differences fall in 450 compiler RELA fields. placements.txt gives
each start followed by symbol VAs in object offset order, recovered
from #115 displacements. The target-assisted layout is an input.
Apply S + A - P with A = -4 at every field. All 21,260 bytes agree
without masks after placement. Twins with different VAs are separate
extents. Repeated builds, callers and prior candidates earn no extra bytes.

offline.log lists raw differences, CFI, 364 direct branch operands
(including 38 within this set), 80 PC-relative literal uses and six
GOT references. The A/B literals resolve across CGUs. Borrowed E/S
fields have identical object text but distinct literal targets. Each
GOT reference uses 0x64e4d08 with RELATIVE addend 0x2eabb50. CIEs
agree. Recompute FDE distances and starts, removing four trailing zero
DW_CFA_nop bytes and updating length only for 0x391ac90. No LSDA in
these FDEs. Controls reject a low-bit flip at every code byte, shifted
destinations, truncation, extension, changed literals and corrupt CFI.

External roles are inferences. The last log rows compare individual
helpers outside their own four-byte relocation slots, separately from
the 34 bodies. Among 35 distinct helper comparisons there are 20 with
zero outside differences, 13 extent differences, one external definition
and three outside differences in write_f64 at 0x25e85a0. In particular
serialize_f64 here is 59 versus 486 bytes. RE-007-risk-borrowed-f64
covers the latter independently. 0x3d517e0 has the width and allocator
calls documented by RE-015-rmp-write-uint-b-115. Its two object candidates
are 788 and 1,966 versus 626 bytes. No helper credit. The wave Time
formatter is a layout model. Its output, the full Address encoding,
other helper implementations, transitive data, vtables, global unwind
and ELF layout remain open. Next compare the four external order writers
at 0x38c8f90 through 0x38c9a60 with this placement graph.
