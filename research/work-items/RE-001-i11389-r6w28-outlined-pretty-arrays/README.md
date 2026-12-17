# RE-001 / #11389 / #3929: outlined pretty-array extent and call audit

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: foundation / dependency serialization. Static observations only.
Base: `9228a69fadf2d3badc918016d2f1c26ffce01662`; latest fetched main checked:
`d9f846824044b33be1a833011c4e5a4befa62333`. Prior worker branch is untouched.

## Result and blocking unknown

**No new compiler-to-target full-extent matches. No byte credit or gate requested.**
The issue's 12-function / 10,608-byte lead is reproducible as three *target-to-target*
address-normalized classes. That is not a reproduction of the issue's unpublished
source harness. The shared residual-twin packet already lists these classes;
this packet adds an exact operand/callee audit, complete decode checks, fresh registry
checks, and reproducible negative compiler experiments, not newly discovered peers.

| Anchor (ELF VA) | FDE bytes | Same-length .text FDEs examined | Equal normalized peers |
| --- | ---: | ---: | --- |
| 0x2608420 | 1104 | 15 | 0x2608420, 0x4713db0, 0x510dea0 |
| 0x2558880 | 832 | 24 | 0x2558880, 0x463cab0, 0x500e8b0 |
| 0x252d310 | 800 | 35 | 0x252d310, 0x256fa00, 0x4607450, 0x46323c0, 0x5019160, 0x502c530 |

All twelve lack an overlapping comparison window both at the checkout base and
at fetched main. `freshness.json` checks the latest registry directly via Git blobs
without switching, merging, or changing shared files. Analysis tool inputs are unchanged.

### Concrete call relationships

The 832-byte class is a caller of the 1104-byte class, not another instance of the
same element function. Its calls at offsets +339 and +355 are respectively:

| Caller | Iterator/helper call | Element writer call |
| --- | --- | --- |
| 0x2558880 | 0x23876e0 | 0x2608420 |
| 0x463cab0 | 0x37c3960 | 0x4713db0 |
| 0x500e8b0 | 0x5133d90 | 0x510dea0 |

At 0x2608420, +515 calls 0x2630fd0 after passing a zero-initialized 42-byte
buffer and length 20. The hex-key role is an inference from these arguments and
the supplied task, not a proof of the original key type. At +546 it calls
0x2607ca0 with the nested compound and second-value pointer. The corresponding
peer calls are (0x3ee7590, 0x4714670) and (0x4e1c140, 0x510e2f0).
The reserve helper also changes: 0x231e050 / 0x43bd910 / 0x5963a10.
Panic data references change. Consequently normalizing these operands does not
prove that the three writer instances behave identically.

The 800-byte class calls distinct helper/element pairs at +307/+323. In particular
0x252d310 calls (0x238f100, 0x2608870), whereas 0x256fa00 calls
(0x2388170, 0x2607eb0). All such destinations, including panic and RIP-relative
slots, are retained per instruction in `measurements.json`.

## Independently authored candidate experiment

`harness/` instantiates pretty serializers with an outlined tuple-element wrapper,
a separate outlined second-element writer, and a result-obscured value serializer.
Nine key/value combinations include unsigned integers, i64, bool, String and an
opaque stand-in. Two BTreeMap callers expose iteration code. These are compiler
experiments, not recovered first-party types or behavior implementations.

serde 1.0.229 / serde_json 1.0.154 use the licensed repository vendor sources.
The final JSON feature set is raw_value + unbounded_depth; Cargo.lock pins the
remaining offline dependencies. The initially requested primitive-types serde
candidate could not resolve `impl-serde` offline (`unavailable-impl-serde.log`).
An initial serde 1.0.228 resolution also failed; the final build uses the existing
vendored 1.0.229 (`unavailable-serde228.log`). No network fetch or dependency change
outside this packet was attempted. The supplied matching source harness is not
present among the address-linked packets found in this checkout.

Two offline builds produce identical nine candidate bodies and compiler relocation
records. None equals a same-sized target FDE outside those relocation fields.
The nearest same-sized bodies still differ in 661–956 unmasked bytes. Candidate
lengths: 788, 794, 983, 941, 956, 902, 1127, 900, 790. These negative results
must not be counted as partial matches. `candidates.json` retains all nine raw
compiler bodies, ELF object hashes, symbols and relocation records.

## Replay and exact options

From repository root:

```sh
python3 research/work-items/RE-001-i11389-r6w28-outlined-pretty-arrays/replay.py
python3 research/work-items/RE-001-i11389-r6w28-outlined-pretty-arrays/rebuild.py
(cd research/work-items/RE-001-i11389-r6w28-outlined-pretty-arrays && sha256sum -c MANIFEST.sha256)
```

Default replay needs Python, capstone and existing repository analysis tools; it
hash-checks the full target and independently decodes `.eh_frame` FDE records.
It compares all `.text` FDEs of the three specified sizes, without a midpoint cut.
Every retained body decodes completely, and internal branch destinations must
be instruction starts. FDE extents are unwind extents, not a claim to enumerate
all functions or prove hot/cold closure.

Target-peer normalization zeroes only decoded RIP-relative displacement fields
and direct external call/jump immediates. Internal branches, stack offsets, literal
constants, opcodes and registers remain exact. Actual resolved destinations remain
in the report. These are analysis masks, **not compiler relocation evidence**.
Candidate comparison masks only four-byte fields of compiler ELF relocation kinds
2, 4, 9, 41, 42. It does not relax instructions or patch target bytes.

Controls reject three changed first opcodes and three extents with truncated final
instructions. The replay compares computed records against the committed report.
Rebuild uses `cargo build --locked --offline --release -j2`, `RUSTFLAGS=-C save-temps`,
opt-level 3, ThinLTO, overflow checks, two codegen units, and packet-local build output.
No captured binary or compiled harness is executed. Tool versions are in `versions.txt`.

`make doctor`, `make verify`, and `make reproduce` passed; verbose logs remain in
`work/w28/`, with compact tails and hashes in `checks.txt`. Default replay and the
independent second build passed (`offline.log`, `rebuild.log`). Coordinator owns
full-suite/catalogue validation. No shared source, registry or catalogue was edited.

## Remaining work

The requested new source matches remain unresolved. Obtain the issue's original
matching harness or make the primitive-types/impl-serde source available through
an authorized offline dependency input, then reproduce the 1104-byte element
body and the BTreeMap iterator caller separately. Establish helper, data, panic
and relocation destination closure before claiming behavior or byte equivalence.
The current candidate source form is not sufficient; this packet preserves that
negative evidence rather than substituting the target peer bodies as source.
