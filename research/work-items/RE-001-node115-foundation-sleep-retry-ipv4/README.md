# RE-001 · sleep_retry with an Ipv4Addr attempt (0x26a1f70) matches

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured executable is only read statically. No gate changes.

## Result (offline.log, records.json)

One function, 568 bytes: all 500 bytes outside relocation fields are equal (504 raw-equal). The census over
every FDE of that size returns only 0x26a1f70.

The source is the shared generic `src/node115-base/src/sleep_retry.rs`, unchanged. driver.rs instantiates
it with an attempt that returns `anyhow::Result<Ipv4Addr>`. The same build also reproduces the
`Spec::wait` instance 0x1561970 (census line in offline.log). That window is already registered by
RE-001-node115-foundation-sleep-retry and is not credited here.

## Build

probe/ only builds the pinned dependencies (anyhow 1.0.86, chrono 0.4.38, tikv-jemallocator 0.6.0).
build.sh is the RE-001-node115-foundation-sleep-retry script with one change: the driver crate has three
codegen units instead of two. lib.rs is that packet lib.rs plus a stand-in for the address source.
check.py compares with the binding and census rules of RE-009-node115-abci-config-readers/harness.py.
It adds one binding case: a field that points at the end of a literal must have the whole literal
just before it in the node (row key `literal_end`). Here that is the end of the default delays
0.001, 0.05 and 1 s (0x5f42e8 to 0x5f4300).

## Observations

- 0x26a1f70 calls the attempt 0x26d4570 twice with only the result pointer. The attempt stores a tag byte at
  +0, an Ipv4Addr at +1 and an error at +8, which is the layout of `Result<Ipv4Addr, anyhow::Error>`.
  It parses text of at most 15 bytes with the IPv4 parser.
- 0x26a1f70 has two callers, 0x2aec443 and 0x2cb7a63, and returns the result pointer in rax.
- It uses the exhaustion template at 0x44b859, the same as 0x1561970.

## Inferences (work notes, not in the log)

- With one caller, or with the callers in the same unit as the instance, our build inlines sleep_retry or
  drops the `mov rax, r13` before the epilogue. driver.rs therefore has two callers in a separate module,
  and the driver crate has three units. This is a build device, not a claim about the node module layout.
- The window is credited to foundation: owners.tsv.gz lists 0x26a1f70 and 0x26d4570 as foundation.

## Limits

- The attempt 0x26d4570 (233 bytes) and the address source 0x1562670 are stand-ins and not compared.

## Reproduce

    python3 -B research/work-items/RE-001-node115-foundation-sleep-retry-ipv4/check.py --out SCRATCH_DIR
    python3 -m unittest tests/test_foundation_sleep_retry_ipv4_115.py
