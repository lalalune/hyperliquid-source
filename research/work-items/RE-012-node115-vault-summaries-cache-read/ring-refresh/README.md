# RE-012 #3921 | Wrapped vault rows through cache and response

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working and reference base b6cd33c2c4099e6f50019e7122e712eae43ff5b5.
Only ring-refresh changes. Ring-handoff stopped at collector entry.
Here the interpreter follows the wrapped data into the installed cache
and checks both the original and selected rows after the query.

## Reproduce

From repository root with Python 3.12.3, rustc 1.95.0 (59807616e),
default linker. Two offline locked release builds of src/info-api via
count-return/build.sh and two optimized builds of populated-refresh/refresh.rs.
Only independent Rust runs natively.

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/ring-refresh
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The packet substitutes synthetic ring storage and its four header words
before compute in the populated-refresh harness. All original downstream
checks remain active. Logical rank i occupies slot (head+i) modulo capacity.
The VA trace in offline.log retains FDE hashes and first occurrences of
instruction edges for five rows starting in slot four of five.

0x2a5837c calls 0x2382fa0. Tag 2 at 0x2382fb7 selects a 208-byte
step with value offset 24. After building the first item, 0x23830d3
through 0x2383100 sum both remaining pointer spans in records by shifting
four then multiplying by the inverse of 13 modulo 2^64. Capacity checked
at allocation is max(4,n). At 0x2383344 the loop promotes the second
pair of pointers and parks the exhausted pair. 0x238335f continues at
0x2383365 for a nonempty promoted slice and exits at 0x238348d otherwise.
Check every promotion span including final zero and every equity input
pointer. The builder slot 0x64e5098 resolves to 0x2ed78c0. Replacement
at 0x2a5c2e0 publishes 120-byte rows read via 0x2a4a9cf.

## Comparison and limits

- Change types include non-ui.
- Runtime logs give n, capacity, head, leader (-1 absent), cutoff,
  selected count and SHA-256 of the paired cache and response text.
- Test results cover 216/216 per build, 120 wrapped. Six counts, four
  leader filters and three cutoffs each use three physical layouts.
  Names, time, TVL bits, closed flags, normal relationship and addresses
  must agree in order with the Rust cache refresh and get result.
- Proof of change includes five rejected corruptions. Both value offsets
  and subsequent stride upset name allocation checks. A wrong slice
  source loses four calls. Altering the reciprocal reaches allocation
  failure with size argument 2^64 minus 5640 in RSI.

The harness supplies live count, leader, time and equity. Context helper,
memory services and local XADD modeling, skipped lock and instrumentation
ranges and response stop at 0x2969743 are as in populated-refresh.
No masks, contention, wire encoding, compiled identity, registration or
gate claimed. Next test the empty tag-two return and zero-length replacement
when a previously nonempty cache triggers a refresh.
