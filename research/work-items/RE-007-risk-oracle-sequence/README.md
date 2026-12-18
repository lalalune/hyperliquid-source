# RE-007 #3916 · How does Oracle read a binary sequence?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
References acdb4330a9 and dde745ba14. This packet checks two first-party
sequence visitors and the destruction paths selected on a decoding error.
Addresses are ELF VAs with exclusive ends. No gate change.

| Complete FDE | FDE record | LSDA | Raw equal | Outside RELA | Placed |
|---|---|---|---:|---:|---:|
| 0x1842f80..0x1843acf | 0x1088238 | 0x1a4e34 | 2734/2895 | 2715/2715 | 2895/2895 |
| 0x2fc9be0..0x2fca7b4 | 0x11c4288 | 0x295bb4 | 2869/3028 | 2848/2848 | 3028/3028 |

## Evidence

The [risk inventory](../RE-007-node115-risk-function-inventory/) attributes
both to Oracle. The direct calls at 0x1b2bcce in [0x1b2a7f0,0x1b2dc0a)
and 0x31d353e in [0x31d2240,0x31d54df) pass stack cursors at +0x4a0
and +0x510. Each writes a zero count 16 bytes into the cursor. The
[offline log](offline.log) gives both call slices and all compared bytes.
The two entries allocate 0x388 and 0x398 bytes on the stack. Both check
for a null or exhausted cursor before reading the first unsigned byte.
The descriptor referenced at +0x26 points through 0x641f050 or 0x6464630
to the literal `struct Oracle with 9 elements` at 0x5caaf4 or 0x7953c0.
The length error calls use 0 for the missing vector and 2 for the missing
ReferenceOracle. Both load 60.0 from 0x459718 at +0x16b for a missing
guard. The first error word is 0x8000000000000000.

The table pairs observed call destinations with inferred fields using the
field order in 9c32d3ad33. The last three rows give the outer seed methods.
The verifier follows them one more level to unsigned-byte visitors.
The first four expectation strings are `a sequence`, `struct ErrDurGuard`,
`struct ReferenceOracle` and `struct MidToSpotOracleEmaTracker`.
All subsequent ones say `a map or a sequence of tuples`.

| Field | Output byte offset | First call target | Second call target |
|---|---:|---|---|
| pxs2 | 0 | 0x2650b20 | 0x38097c0 |
| err_dur_guard | 400 | 0x2d4f710 | 0x38dc7d0 |
| ror | 24 | 0x25d6720 | 0x3670660 |
| msoe | 176 | 0x2d176e0 | 0x38b6fd0 |
| lmpe | 240 | 0x27247f0 | 0x35ff890 |
| psro | 272 | 0x2725cf0 | 0x36029e0 |
| pmpo | 304 | 0x233fb40 | 0x3b70520 |
| pmep | 336 | 0x233fb40 | 0x3b70520 |
| mpcg | 368 | 0x2342d20 | 0x3b70f80 |

The first success path copies 152 bytes through 0x64df508 at +0x931.
The second does this at +0x992. Output stores extend through +0x1af.
The vector release scales capacity by 96 and both EMA deque releases
scale by 56. On final-field failure the first visitor calls 0x2470760
for both EMA tree cases (+0x88c and +0x8c1). The second calls 0x392cb90
at +0x879 and iterates directly via 0x3906900 at +0x93b. This difference
also appears in the landing-pad drops. Both 39-byte drops in the first
build tail-call the same tree release. The second pair contains two
155-byte drops that call the same iterator step. Each pair of folded
tree or step symbols has identical object bodies and relocation lists.

## Implementation and comparison

[probe.rs](probe.rs) extends the MIT [ReferenceOracle model](../RE-007-risk-reference-oracle-bin/)
with the nine-field shape and map types informed by RE-008-alt-oracle-hip3-template.
The vector uses a 96-byte layout surrogate. EMA and time internals, successful
array and map decoding and the original Rust type names remain unresolved.
The map visitor models rejection only. A nonempty binary payload fails at
the first byte in this specialization. Later paths are static observations.

[run.sh](run.sh) uses the locked risk-question-rmp dependencies, rustc
1.95.0, opt-level 3, overflow checks and local ThinLTO. Four codegen units
and import limit 75 reproduce the first visitor. Raising only that limit
to 80 produces 2918 bytes, preserved as a negative control. The second
build retains additional owning iterators and uses 16 units and limit
300. The extra iterator for the ReferenceOracle outer map and the larger
unit count recover its 772-byte drop, previously 646. These are reproducing
settings. The node's original build graph and flags remain unknown.

[compare.py](compare.py) checks two builds per visitor, requiring identical
STT_FUNC bytes, relocation lists and decoded unwind records. Each visitor
has 45 four-byte x86-64 PC32, PLT32 or GOTPCREL fields with addend -4.
[records.json](records.json) records offsets, object symbols, destinations
and full hashes. Placement evaluates S+A-P against fixed destinations from
the disassembly. Only those fields are masked. Replays across checkout
roots use the adjacent packet's symbol-ID canonicalizer, preserving symbol
paths and alias patterns. Decoded CIE, CFA, personality, LSDA, types,
filters and all 21 call-site rows per visitor agree. The check covers
the expectation descriptors, formatter and visitor tables, default f64,
allocator and panic slots, and memcpy GLOB_DAT. Both overflow Locations
point to value.rs at line 1096 column 17. The object path is 60 bytes
and the target path 64.

31 of 35 helper comparisons qualify outside relocations, counting each
target once. These include the four nested map visitors. The two final
seeds (0x2342d20 and 0x3b70f80) build to 142 bytes against 152. The
targets spill two additional XMM words after the visit_u8 call. The
849-byte tree drop at 0x2470760 has 14 unmasked differences from two
instruction order changes. The 0x3906900 iterator builds to 958 against
938. Further callee closure, exact data layout, final linkage, full
exception tables and component identity remain open. Only the two
visitors are registered. Next isolate the two seed spills by comparing
the optimization of the shared guard-map decode across codegen units.

## Reproduce

Run at the repository root on Linux x86-64 with cached locked dependencies,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Only the new Rust tests
run. No captured code is executed.

```sh
p=research/work-items/RE-007-risk-oracle-sequence
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/oracle-sequence.log
cmp "$p/offline.log" work/oracle-sequence.log
python3 -B "$p/register.py"
make verify catalogue-check
```

The six tests cover empty, truncated and wider binary prefixes, every
first byte with and without a suffix, field rejection, offsets and defaults.
A low-bit flip at every byte position fails placement. The mask comparison
alone accepts exactly the 360 operand mutations. Both one-byte shifts
fail for each window. These controls test the model and comparison only.
