# RE-012 #3921 | Populated compute through replacement and filtered response

Info API, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base aa9696f680bf03f41160263c2f166da07160395f.
Only this packet changes. Previously builder-selection placed records
directly in a fixture vector and populated-tree tested iteration alone.
Here target instructions populate and install the allocation used by the
response collector. Static observation with synthetic state.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3 and rustc 1.95.0
(59807616e). Two locked offline release builds of src/info-api via
../count-return/build.sh and optimized Rust probes with default linker.
Only independent Rust runs natively.

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/populated-refresh
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

offline.log includes ELF VA FDE hashes, relocation and first traversal of
each instruction edge from compute for the 16-row no-leader cutoff-zero
case. For wrapper entry and cleanup see ../compute-handoff. The table
at state +0xb00 has [2^63, root, height, count] at +0x1588.
0x2a5837c enters 0x2382fa0. The first and subsequent values from
0x2390bf0 reach 0x2ed78c0 by indirect calls at 0x238308c and 0x2383409
through RELATIVE slot 0x64e5098. At the equity boundary check every
value pointer and the context [table word at +0x1338, table+128,
table+0x670]. The first build precedes the vector allocation.
0x2383102 loads remaining, 0x2383144 compares the incremented size
against five and 0x2383162 multiplies capacity by 120.

The update releases an old capacity-seven length-zero backing store
under lock 8 and installs [max(4,n), vector, n] with lock returned to
zero. 0x2a4a997 reads that vector, 0x2a4a99e scales the published
length and 0x2a4a9cf enters 0x235d840. Check the original rows again
after filtering and compare the response staged at 0x2969743.

## Comparison and limits

- Change types: non-ui
- Test results: 72/72 per build using VaultSummary::from_source,
  VaultSummaryCache::refresh and get. Counts 1,3,4,5,11,16 include
  one internal root. Four leader choices and three cutoffs per count.
- Runtime logs: case rows show count, observed checked capacity,
  cutoff, leader (-1 absent), selected count and SHA-256 of the Rust
  line excluding newline. Compare both vectors in order including
  names, milliseconds, TVL bits, closed flags and both full addresses.
  Normal relationship only. Capacity is checked separately on target.
- Proof of change: five byte mutations rejected at minimum capacity,
  element size, subsequent context store, publication and read stride.

Supply live count, captured leader, clock and equity. Stub 0x44e0810
after checking its input word, allocation, realloc, free and memcpy.
Model byte-checked XADD locally at 0x2a583b7. Skip payload lock and
instrumentation regions between 0x2a4a5a6 and 0x2a4a997 and between
0x2a4ab05 and 0x2a4a8a4. No masks, contention, wire serialization,
compiled match, registration or gate claim. Next verify the alternate
two-slice input at 0x2382fb7 including the first-to-second slice switch.
