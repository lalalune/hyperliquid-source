# RE-001 #3906 · Formatted L1Map entries

Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `a2c025de98`. Can the integrated map explain the lazy
initialization, string lifetime and cleanup of both latency entries?

## Observations

Two complete .text FDEs in half-open ELF VAs. [census.json](census.json)
records the callers, raw hashes, symbols, relocation offsets and destinations,
CIEs, FDEs and exception tables. [bodies.bin](bodies.bin) holds the two
unmodified Rust FUNC sections in table order.

| Entry | FDE range | Calls | Raw equal | Equal outside fields |
| --- | --- | --- | ---: | ---: |
| Numeric step | 0x4da5d60..0x4da5f8a | 0x5b299d2 | 485/554 | 482/482 |
| Validator writer | 0x4da6ab0..0x4da6c79 | 0x514f91c, 0x57d507e | 403/457 | 401/401 |

* In 0x5b298d0 the call at 0x5b299ba to [0x4dca370](../RE-001-node115-foundation-map-wide/)
  writes the entry at rsp+8. RSI and RDX at the second call reference the
  saved word at +0x98 and a zero byte at +0xe0. At 0x4da5da0..0x4da5e01
  the three arguments use seq_task, begin_block and the
  [decimal key](../RE-012-node115-runtime-low-sampler-key/) through slot
  0x64eaaf8. The template at 0x440e47 separates them by slashes.
  Mode zero and 0.01 go to 0x1548bb0. After releasing the temporary,
  flag 1 sets byte +0x25c. The stores at 0x4da5e55..0x4da5e68 set
  words 0 and 1 to 1 and 0x3f847ae147ae147b. These agree with the
  [step timing path](../RE-012-node115-step-samplers/) and an optional
  secondary 0.01. The flag-one case is a branch control only.
* In 0x514ef40 and 0x57d4af0 the preceding calls at 0x514f907 and
  0x57d5069 use [0x4dcb0d0](../RE-008-node115-l1map-entry-global-layouts/).
  Each passes the same destination to the entry method. The template
  at 0x44924b has an 18-byte validator_latency/ prefix and one argument.
  Slot 0x64e5c08 leads to 0x581fe40, then slots 0x64e0ae0 and 0x64e0b78
  lead through 0x150d0c0 to [H160 Debug](../RE-002-node115-primitive-types-link/)
  at 0x5bb78a0. The 20-byte key copy at 0x4da6b67..0x4da6b76 agrees.
  The [daily and hourly operations](../RE-008-line-writer-owners-115/)
  at 0x4da6b1c and 0x4da6b2f precede the temporary release at 0x4da6b44.
* Entry tag 1 bypasses construction. Tree values have strides 608 and
  176. Ring pairs have strides 616 and 200 with values at +8 and +24.
  Both bounds failures reference base/src/l1_map/entry.rs at 64:17.
  A synthetic bad ring entry tests this branch without asserting that
  normal lookup produces a malformed index.

## Implementation and comparison

[task.rs](task.rs) and [writer.rs](writer.rs) instantiate the unchanged
[base map](../../../src/node115-base/src/l1_map.rs). Taking the method
by address retains the standalone symbol. [deps.rs](deps.rs) and the
[observer](../RE-001-node115-l1map-sampler/observer.rs) model only
the ABI and selected fields. The [allocator](../RE-001-node115-l1map-sampler/jem.rs)
is compilation-only. The probes use rustc and the sysroot directly.
Tests use the ordinary allocator and no files, clocks or captured code.

Initial format! builds gave 560 and 460 bytes. Scoping format_args!
inside a block passed to std::fmt::format ends the argument lifetimes
before the constructor call and eliminates the excess stack spill.
The exact source spelling remains unknown. In two separate builds,
both functions and their relocation records agree. Of 1,011 bytes,
888 agree raw. All 883 outside 32 four-byte PC32, PLT32 or GOTPCREL
fields agree. Each field must be zero with addend -4 in the object
and resolve to its recorded destination in the target. The replay
rejects truncation, extension and a bit flip at every byte, fields
included. CFI programs match after isolating the CIE reference, PC and
LSDA pointer. The CIE personality displacement leads to 0x64efa28.
Both LSDA byte strings match in full (24 and 20 bytes).

## Reproduce and limits

Run from the repository root on Linux x86-64 with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0. The [log](offline.log)
contains input hashes, compiler commands and seven test runs including
two shared map tests in each harness. Only newly built tests execute.

```sh
p=research/work-items/RE-001-node115-l1map-formatted-entries
python3 "$p/census.py"
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For regeneration use --write on both scripts in order, then make catalogue.
No twin or acceptance gate credit. Tree insertion object/target sizes are
3975/395 and 4583/430. Ring insertion sizes are 288/286 and 301/286.
String Display at 0x5616320 has equal length only in this comparison.
Constructors, formatting, panic coordinates in local Rust, allocator,
imports, personality and external helper placement remain open.
No whole-ELF, vtable, runtime or complete layout claim. Next compare
the threshold dispatch and format argument lifetimes in 0x4da7e20.
