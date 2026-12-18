# RE-010 #3924 · SpotDeploy pair guards in all three dispatch paths

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `50268e8fab224dca309df555431736334dfc815d`. Static analysis only.
Addresses below are ELF VAs. The three disjoint guards qualify after relocation.
No gate change.

## Evidence

The [dispatch scope](../RE-010-node115-action-dispatch-scope/scope.tsv) lists
each as private to one SpotDeploy handler. That call relationship supports
allocation to action-dispatch. The exchange inventory's adjacency brackets
do not prove an original source module. The [earlier exchange experiment](../RE-010-i3919-exchange-spot-pair/)
isolated the two upper copies and a 14-byte residual. Its negative record stays intact.
The Rust and verifier here adapt that MIT work and import its error layout.

| Path | Parent FDE | Call | Guard FDE, half open | Continuation | Field witness | Message |
|---|---|---|---|---|---|---|
| central | 0x2948700 | 0x29489ef | 0x2c56940..0x2c56a74 | 0x2c53850 | +0x3a80 | 0x60e695 |
| timed (compact) | 0x5439d70 | 0x543a0c8 | 0x55cae20..0x55caf54 | 0x55c4cc0 | +0x3ad8 | 0x92a2af |
| recording (extended) | 0x5439240 | 0x5439598 | 0x55caf60..0x55cb094 | 0x55c5530 | +0x4648 | 0x92a2af |

All three call sites advance the payload by eight, pass it in RCX and
test the returned word against 0x1a2. Success reads the qword at +8 and
writes tag 9. The guard compares the first u64 against the count at
RSI+0xb8 before testing for zero, then checks the second u64. Out of
range returns 0xfa and the offending index. With a nonempty table,
base zero wins over an invalid quote and yields 0xee with the 29 bytes
`cannot use USDC as base token`. An empty table rejects zero as out of range.
Quote zero and equal nonzero indices can reach conversion.

The conversion arguments are [0, 1 << 20, 0], -52, true, true, true,
consistent with decimal 1.0. The tag test at +0x90 precedes the eager
0xb0 error store at +0x95. Failure returns 0xb0. Success drops the unused
error and passes the pair and 16-byte value to the continuation.
In central the continuation takes the address at +0x3a80 and compares
the dword there with 2. In both upper layouts it passes the indicated
field to 0x591e620. These are distinct layout witnesses. No equivalence
of the three fields or their Rust types is assumed.

## Implementation and comparison

[The probe](pair.rs) reads Option presence before constructing the eager
error, and checks success preservation in debug builds. The release build
uses ordinary rustc scheduling. Removing the observation and debug assertion
restores the reversed store and compare in every copy, with unequal bytes
at offsets 0x90 through 0x9d. This isolates a sufficient source change.
The original spelling is unknown.

Two fresh objects agree on function sections, relocation symbols and frames.
[The archive](census.json) includes target bytes, control objects by function,
raw differences, destinations and unwind data. [bodies.bin](bodies.bin)
concatenates the unplaced compiler sections. Each 308-byte symbol matches
one full target FDE. CIE, CFA program, range and absent personality/LSDA
agree via unwind_compare_115. The only masks are four 4-byte RELA fields
with addend -4 per function. PLT32 at +0x8c, +0xb4 and +0xe8 binds
0x5c43c60, 0x42320d0 and the continuation. PC32 at +0x103 references
the exact literal above. Both the symbol roles and target destinations
are checked. No opcode, branch or instruction order normalization.

| Path | Raw equal | Equal outside fields | Without early presence read |
|---|---:|---:|---:|
| central | 292/308 | 292/292 | 278/292 outside fields |
| timed | 293/308 | 292/292 | 278/292 outside fields |
| recording | 293/308 | 292/292 | 278/292 outside fields |

One reconstruction accounts for three separate code extents, 878/924 raw
and 876/876 outside fields. No credit for the surrounding callers, drop
glue, conversion, continuations or data. All 308 single-byte flips per
guard, corrupt caller displacement and success tag, altered layout witness,
literal and CFA were rejected. Rust tests use doubles for conversion and
publication to exercise branch precedence, failure and propagation.

## Reproduce

From the repository root with rustc 1.95.0, Python 3, Capstone and
pyelftools. No external Rust crate or Cargo graph is needed. The verifier
runs `rustc +1.95.0 --edition=2021 --crate-name exchange_pair --crate-type=lib --emit=obj -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes pair.rs -o pair.o`
in fresh directories under work/. Only the independently built tests run.

```sh
p=research/work-items/RE-010-node115-dispatch-spot-pairs
python3 "$p/census.py" > work/spot-pairs.log
cmp "$p/offline.log" work/spot-pairs.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 --edition=2021 --test "$p/pair.rs" -o work/spot-pair-tests
work/spot-pair-tests
```

## Remaining gaps

Caller and continuation checks cover selected instructions inside decoded
FDEs. Their full bodies, concrete exchange and error types, helper effects,
vtable and linker placement, and whole-image identity remain open. Next
compare the shared upper continuation shape at 0x55c4cc0 and 0x55c5530.
