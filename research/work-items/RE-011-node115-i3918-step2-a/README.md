# RE-011 · #3918 · Position reads and the ABI error cleanup

Worker A, component `evm`, lalalune/hyperliquid-source. Original base
`724f3d16415d4a506ae8443035b59711a1751aa5`. Linux x86-64 node #115 only,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can one Rust implementation reproduce the two widths, the five cleanup
sites per reader and the cleanup routine itself? Both readers reproduce
the selected behavior and external references. **Only the shared cleanup
matches as a complete placed function.** No gate or registry changes.

| ELF VA, exclusive end | Target bytes | Three codegen units | One codegen unit | Selected result |
| --- | ---: | ---: | ---: | --- |
| `0x38e41f0..0x38e487c` · 0x0813 | 1,676 | 1,534 | 1,708 | 32 bytes long |
| `0x38e1060..0x38e1756` · 0x0800 | 1,782 | 1,667 | 1,806 | 24 bytes long |
| `0x38f9750..0x38f9825` · Alloy Error drop | 213 | 213 | 191 | 193 equal before placement, 213 after |

[Candidates](candidates.json) gives two new unmatched extent rows and **one
replacement** for the existing `foundation` / `vendored-crates` ID in
`dep-vendored-crates-06.json`. Preserve the previous evidence when reviewing
that replacement. No new aligned windows, zero additional first-party EVM
bytes. The two profiles are alternatives. Their functions do not constitute
a single matched link.

## Prior work and scope

The initial live scan at the base found 1,144 shards. During the work the
shared checkout advanced. The [repeat scan](scope.log) found 1,184 shards,
613 distinct aligned first-party EVM intervals, three unrelated extent
mismatches and no overlap with either callback. The seed list was empty.
The progress document at the base listed 603 windows. Local refs only.
No hosted PR count or submission. The main replay reads no registry or Git ref.

The [tuple admission](../RE-011-i3918-precompile-routing/position-inputs/README.md),
[market checks](../RE-011-i3918-precompile-routing/position-market-admission/README.md)
and [tree hits](../RE-011-i3918-precompile-routing/position-tree-hits/README.md)
already cover input and selected snapshot semantics. The
[position helper](../RE-011-node115-position-38bebf0/README.md) was already
registered. The earlier i3918 A/B packets covered LOG and system transfers,
pair A covered user membership and 0x0810, and pair B covered database
unwinding. [Batch 2](../RE-011-node115-evm-identity-batch-2/README.md)
already had the 213-byte unplaced drop body. The foundation relocation
wave 3 placed copies elsewhere. This comparison rebuilds the two position
callers, resolves the 191 versus 213 byte cleanup difference and places
the specific copy reached by all ten sites.

## Observations

All addresses are unrebased ELF VAs. The code file offsets are VA minus
4096. [Records](records.json) includes actual FDE bytes, CIE references,
displacement calculations, instruction differences and controls. The
verifier checks the header index, FDE start and span, full decode, the
20-byte address in each dispatch row and the RELATIVE relocation at +24.
Rows `0x646e500` and `0x646e4e0` select wide and narrow respectively.

* After preflight, the first four static cleanup sites initialize tag 1
  at rsp+16 (wide) or rsp+24 (narrow). The 31 and 63 length comparisons
  follow the first and third calls. Short inputs bypass later initializers.
  The fifth site uses the same slot and precedes allocation of 13 bytes.
  [Batch 4](../RE-011-node115-evm-identity-batch-4/README.md) identifies
  the type failures. Replay checks the `(address,uint32)` and
  `(address,uint16)` literals reached at `0x38988b0` and `0x38984a0`,
  plus the stores of tag zero and the borrowed string marker.
* The drop entry tests bit mask 0x6fe for tags through ten. Tag 1 returns
  immediately. Tag zero tests the capacity at +8 and skips its release
  for the borrowed marker. The +32 capacity then controls release of
  the other buffer. With one codegen unit the two +8 checks compile as
  TEST/JLE. The target and three-unit object use MOV/NEG/JO/JAE in both
  places. The latter distinguishes zero and signed minimum. Both tests
  skip zero and that marker and release a positive capacity. No inference
  for invalid layouts. See the full [disassembly](disassembly.txt).
* Calls at `0x38e44d2` and `0x38e139a` pass the widened index to
  `0x38bebf0`. Its archived 651-byte comparison is rechecked. The +28
  tag is compared to 2 at `0x38e44eb` and `0x38e13b3`. The error triple
  is forwarded before reply charging. Success encodes five big-endian
  words with sign extension in words one and three. The final add at
  `0x38e46a0` or `0x38e156e` is 0x1888 on top of 33 times input length.

## Implementation and comparison

[main.rs](main.rs) adapts the MIT [batch 6](../RE-011-node115-evm-identity-batch-6/harness/src/main.rs)
reader, panic handling and result layout. The typed argument conversions,
position callbacks and [test driver](probe.rs) are local Rust. Only the
observed context prefix is used. The driver substitutes a recording helper
for the state lookup and injects a five-field result or an owned error.
Names and layouts are compatible interpretations. New code is MIT.
The locked vendor graph and its upstream licenses are unchanged.

[build.py](build.py) copies that harness into private scratch and replaces
only its binary source with the two packet Rust files. Release, ThinLTO,
overflow checks, vendored jemalloc and alloy-sol-types 1.6.1. Each variant
is compiled twice serially with one job, forcing the final crate to rebuild
and reusing dependencies. [compiled.json](compiled.json) identifies the
complete post-LTO STT_FUNC sections, objects, offsets into [raw.bin](raw.bin),
exact symbols, RELA entries and fixture results. Both runs must agree on
the selected objects and all test output. Object names and hashes can be
sensitive to changes of toolchain or source location. Across checkouts,
replay omits the whole-object hashes and normalizes Cargo object-name
hashes, Rust symbol suffixes and LLVM anonymous-label hashes for the
metadata comparison. Each local pair must agree verbatim. The rebuilt
7,119 bytes, all relocation fields and fixture results are checked.
The verifier independently regenerates the full placement, disassembly
and records from each set of names and requires identical outputs.

The three-unit callbacks retain out-of-line validation, ABI encoding,
reallocation and overflow paths. One unit inlines these operations.
Both one-unit bodies agree with the target on the **ordered 29 external
fields each** (direct destinations, slots and TLS). The comparison excludes
constant-pool references. Both targets use the mask at `0x454f90`. The
wide compiler object has a different 16-byte constant at field +183,
left unplaced. The narrow build has no local pool relocation. Neither
callback is aligned, masked, truncated or padded for credit. The instruction
diff abstracts local branch destinations only for diagnosis. Exact
addresses and bytes remain in disassembly.txt. Input staging, validation
SIMD, error materialization and output register selection still differ.

The verifier recovers common symbol addresses from the separately
rechecked 0x0801 object and target, before placing the selected functions.
It strips compiler symbol suffixes for lookup only. For the two special
calls it uses the registered position address and the tuple-specific
failure helpers above. Each four-byte PC32, PLT32 or GOTPCREL field uses
destination plus addend minus field VA. TPOFF32 uses the witnessed
thread offset -0x460 plus 0 or 8. The [placement archive](placed.bin)
contains the two hypothetical caller placements and the complete drop.
No target instructions are used to construct code.

For the drop, offsets 66, 112, 182 and 201 bind to `_rjem_sdallocx`
slot `0x64df4a0`, RELATIVE to `0x635de30`. Offset 209 binds to
`_Unwind_Resume@plt` at `0x63f0a50`, checked through JUMP_SLOT
`0x64ee178`. All addends are -4. These 20 bytes are the only unplaced
differences. The final full comparison has no mask.

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) with exact compiler versions and
commands. Run from the project root with the installed Linux Rust 1.95.0
toolchain, C build tools, Python, Capstone and pyelftools.

```sh
p=research/work-items/RE-011-node115-i3918-step2-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/main.rs" "$p/probe.rs"
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
cmp -n 213 -i 0x38f8750:3514 artifacts/node/115/hl-node "$p/placed.bin"
```

Proof of change: The short drop differs at both capacity checks. Three
units reproduce the existing object hash and resolve all five operands.
The verifier rejects wrong dispatch and failure type, altered tag and
gas immediates on each side, changed external fields, shifted allocator
and PLT addresses, truncation, a missing relocation and one flip at
each placed drop byte. The default check uses archived objects.
`--rebuild` also compiles and runs only the Rust fixture driver.
For regeneration, run `python3 -B "$p/build.py"` then
`python3 -B "$p/verify.py" --record` before refreshing the manifest.

Runtime logs: [cases.py](cases.py) checks 1,604 distinct synthetic rows per
build against a separate integer and byte oracle derived from the target
operations. It covers every single-bit mutation of 65 zero bytes, lengths
through 2,001 at selected cutoffs, gas just below and at each applicable
charge, maximal indices and signed and unsigned return boundaries.
It checks invocation count, exact key, slice identity, errors and all
160 result bytes. One set of fixtures repeated across builds. No node or
visor execution. Shared repository checks belong to the coordinator.

Unresolved work includes the complete callback bytes, real helper wiring,
allocation failure and panic behavior, unwind metadata, vtables and
whole-link identity. Next isolate the additional input load at +15 before
the third drop and the vector validation that follows the fourth call.
