# RE-007 #3916 · Who owns each deficit vector on unwind?

Risk, Rayon 1.10.0 dependency. Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 87dea0e3bba2905f2999e9ad0f9ff1df4cd71f6a.
Static analysis only. No node execution.

## Reproduce

From the repo root use the two offline builds and pair prefixes in
[consumer-placement](../consumer-placement/README.md), rustc 1.95.0,
locked release ThinLTO, overflow checks, saved objects, v0 mangling.
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33.

```sh
p=research/work-items/RE-007-node115-risk-deficit-consume
python3 -B "$p/consumer-placement/check.py" work/pair1- work/pair2- >work/risk-built.json
cmp work/risk-built.json "$p/consumer-placement/result.json"
python3 -B "$p/consumer-unwind/cleanup.py" work/pair1- work/pair2- >work/risk-unwind.json
cmp work/risk-unwind.json "$p/consumer-unwind/result.json"
CARGO_NET_OFFLINE=true python3 -B -m unittest tests/test_risk_deficit_{consume,collect}_115.py -k committed -k records -k corrupted -k manifest
```

The unfiltered unittest run timed out. Eight focused tests passed (tests.log).
The two-build comparisons above check the emitted objects directly.
For the first pair both crates built in a shared target directory and their
distinct recon codegen objects were copied into separate pair directories.
The second pair used separate clean targets. Each symbol was selected once
per build, with its own object relocation evidence.

## Evidence

The prior placement bound calls but did not establish the cleanup destinations.
The paired PC32 fields at FDE+8 and +17 identify the function and its LSDA
in each Rust object. The target FDEs at ELF VAs 0x12a07b0 and 0x11e9828
point to these raw-equal tables (length includes the four-byte header).

| Code VA range, exclusive end | LSDA VA | Bytes | Protected call | Landing |
| --- | --- | ---: | --- | --- |
| 0x442db80..0x442dc10 | 0x338a2c | 12 | 0x442dbc0 | 0x442dbe6 |
| 0x35c3200..0x35c3316 | 0x2b74e4 | 20 | 0x35c32b2 | 0x35c32c0 |

The table covers the last byte of every call, with no landing for the
other nine, including the transfer at 0x442dbd2. See result.json for
the full instructions, LSDA bytes, ranges and paths. Both landing pads
preserve the exception, skip zero capacities, pass capacity times 48 and
zero flags through the allocator slot and resume at 0x63f0a50.

## Implementation and comparison

The caller saves its accumulator at rsp+16. On producer unwind it releases
that buffer only. The inner frame loads incoming capacity and pointer into
rbp and r15, keeping the accumulator in rbx. On reserve unwind it releases
incoming first at 0x35c32ec, then accumulator at 0x35c3308 when allocated.
This supports by-value ownership transfer. The static walk uses the observed
zero tests as branch inputs and checks the release sequence and resume
edge. Two outer and four inner combinations are structural checks.
For a valid Vec, incoming capacity zero implies length zero, which cannot
exceed remaining space and reach reserve. Those paths are controls only.

## Results and limitations

Both builds reproduce the earlier 422/422 placed code comparison. Both
exception tables match raw, 32/32 bytes without masks. Rejected 32 byte
flips and two redirects to valid instructions skipping exception saves.
Proposed data candidates only, pending overlap review. No gate change.
No FDE byte equality claim, unwind runtime test, linked binary equivalence
or allocator behavior claim. Next resolve why the consume crate emits
a 262-byte inner helper versus the target's 278 and test whether one
Rust instantiation can retain both matching bodies.
