# RE-002 #3929 · Node #115 vendored memchr detector placement

Linux x86-64 hl-node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `dbfef03b4128120ac8ef111e7b7d9f4e9839f319`. Static offline analysis only.

## Coordinator candidates

The catalogue gives both entries a memrchr_raw example symbol. The
[JSON position packet](../RE-002-node115-json-read-positions-link/) already
distinguished their roles while linking the caller. Here the two detector
bodies themselves are rebuilt and placed. Replace the comparisons in place.

| Existing ID | Source selector | Raw equal | Placed equal |
| --- | --- | ---: | ---: |
| node115-alt-dupkey-w1-47562d0 | memrchr_raw::detect | 73 | 87 |
| node115-alt-dupkey-w1-4756570 | count_raw::detect | 72 | 87 |

Ten resolved fields add 29 raw equal bytes with zero masks. No new extent,
registry edit or gate credit. The log retains 2.8.3 compiler and placed hex,
offsets, ELF relocation types, addends, destinations and per-body hashes.

## Observations and attribution

* The vendor inventory's two paths and build provenance's first directory
  offset 0x433c6e and two occurrences agree with the capture. Both reports
  leave the version open. Full path starts appear in the log.
* The verifier pins the comparison reports and checks all their linked
  slices against the ELF. SliceRead::position_of_index at 0x5c56920 calls
  both slots with byte 10. At 0x5c5694c the caller tests a tag then subtracts
  the base from RDX and adds one to the offset. At 0x5c5698e it increments
  RAX with an overflow branch. These uses support reverse search followed
  by line counting. Two RELATIVE hops per slot identify the initial detector.
  The compiler emits a separate eight-byte FN object for each with one
  R_X86_64_64 reference back to its own detector.
* The [memchr link packet](../RE-002-node115-memchr-link/) supplies the
  four backend assignments and a disjoint memchr2 detector for the two
  shared std_detect GOT references. The earlier caller proof used detector
  destinations, so these reports are related evidence. The replay takes
  no displacement from either measured detector for placement. Each
  compiler section supplies three GOTPCREL and two PC32 fields. Write
  signed little-endian S+A-P using the slot address for GOT references.
  Check each whole body against the capture. The indexed FDEs are decoded
  again from .eh_frame using the zR CIE's signed PC-relative encoding.
  Following both conditional successors and treating the helper call as
  returning reaches all 28 instructions per detector through the tail jump.
* Swapping the backend pairs while keeping the correct dispatch slots
  breaks 4 and 8 bytes respectively. Flipping JS to JNS in each compiler
  body also fails comparison. All three releases agree here. The earlier
  2.8.3 line 1215 versus 2.8.2 line 1209 count-location discrepancy remains
  outside these detectors. This replay establishes neither a production
  Cargo pin nor the absence of local edits. Exact build flags, private
  behavior elsewhere and live backend selection remain unknown.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
rustc 1.95.0 (59807616e). Run from the root with the authenticated ELF.
Use make fde-index if the index is absent. The verifier takes an optional
directory of memchr-{2.7.4,2.8.3,2.8.4}.crate archives and defaults to the
Cargo registry cache. It checks SHA-256 pins in CRATES before extraction.
Unmodified crates.io source under MIT or Unlicense is compiled serially
as objects with opt-level 3, overflow checks, default, std and alloc.
No Cargo graph is inferred and no compiled code is executed.

Proof of change: The following replay checks the two complete windows and
both controls for every release.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-memchr-proof
make doctor
make verify
python3 -B "$p/verify.py" > work/memchr-replay.log
diff -u "$p/offline.log" work/memchr-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log)
