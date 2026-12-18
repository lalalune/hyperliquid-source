# RE-008 #3928 · Which record is inside the delegated user maps?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Staking, with one shared serde_json dependency. Base c6aea93ba7 and
the lane's RE-008-staking-json-state build. Static analysis only.
All addresses below are original ELF VAs and ends are exclusive.

## Evidence

At 0x2c7a100 CStaking calls 0x2ce58c0. Its lea at 0x2ce58d4 references
the 11 bytes delegations at 0x60cb97. It calls 0x2c795a0 at 0x2ce591a.
The following chain follows both the compiled object's PLT32 symbol
and the decoded destination in the capture. census.json retains the
instructions, literal comparisons, code hashes and unwind records.

| Target FDE | Meaning in this build | Call to next row | Raw equal | Unmasked equal | Status |
|---|---|---|---:|---:|---|
| 0x2c795a0..0x2c797dd | Delegations | 0x2c79606 | 517/573 | 517/517 | control |
| 0x25abc40..0x25abd9a | serialize_entry for user_to_delegations | 0x25abd48 | 324/346 | 322/322 | control |
| 0x2565f90..0x25667de | outer map collect_seq | 0x256646f | 2031/2126 | 2030/2030 | dependency |
| 0x2551520..0x2551c7e | inner map collect_seq | 0x255190d | 1792/1886 | 1790/1790 | control |
| 0x2c78f10..0x2c791cd | UserDelegation | | 629/701 | 629/629 | staking |

The first row references user_to_delegations at 0x60eaa1 and
validator_to_state at 0x60ccd2. Only the first branch is followed here.
At 0x2565fd0 the outer collector compares the iterator tag to 2.
The deque arm advances by 56 bytes at 0x25660c5 and obtains the value
at +24 at 0x25660ce. The tree arm calls 0x2385b20 at 0x25660e5.
The key path passes lengths 42 and 20 to the hex writer at 0x2630fd0.
The output includes array delimiters and indented pairs.

The inner record writes t (0x60c480, referenced at 0x2c78f65) before w
(0x60d26c at 0x2c78fe2). The code takes rbx+8 at 0x2c78f86 before the
collect_str call at 0x2c78fcf. At 0x2c78ff3 it passes rbx itself to
the entry writer, which loads a word at 0x25970b6 and calls 0x25fba40.
These bytes support a Time and an unsigned amount in the order shown
in delegation.rs. The names locked_until and amount are inferred using
src/node115-staking/src/delegation.rs. The comparison cannot determine
wrapper names, timestamp semantics, or the decoding rules.

## Implementation and controls

build.sh extracts the locked MIT project harness at
1a3e8927f730fedbf665a865d68d041d5cdce9a8 and uses the sibling
RE-008-staking-json-state roots. Its control retains the three-word
UserDelegation and ordinary iterator. Those give 836 and 2,672 bytes.
The candidate uses the two fields above and isolates the tree iterator
step in tree.rs, following RE-002-node115-json-l1map-pair-seq. Additional
integer writers and Vec growth calls provide compilation context only.
The candidate's outer and leaf bodies together agree at 2,660 of 2,827
raw positions. 2,659 of 2,659 positions outside the 8 PC32, 27 PLT32
and 7 GOTPCREL fields agree. Each masked field is an unmodified
four-byte zero operand with addend -4 at the end of a decoded instruction.
The shared collector is assigned to foundation under vendored-crates,
consistent with its inner collector. Only the 701-byte record is new
first-party staking coverage. Neither new body is raw equal.

Two clean builds reproduce the same five bodies, relocations and references.
The concatenation in bodies.bin is in table order. Each full FDE ends
before int3 padding. Both new CFI streams (63 and 59 bytes including
padding) and their 24-byte zR CIE match. Neither FDE has an LSDA.
The checker rejects truncation, shifts by one byte in either direction,
omission of every single mask and a low-bit flip at every unmasked byte.

Matching a body alone leaves two possible entry functions and three
inner collectors in each build. The other entry points to a 1,886-byte
collector. The other inner collectors call 748-byte StakingUserState and
809-byte EpochDelegation writers. Only the selected path has the observed
child lengths of 2,126 and 701. There is no extra credit for the controls
or alternative monomorphizations.

## Reproduce

Linux x86-64, rustc 1.95.0, ThinLTO, opt-level 3, overflow checks,
serde 1.0.229, serde_json 1.0.154, pyelftools 0.33 and Capstone 5.0.7.
The pinned commit must be present locally. All commands run from the
checkout root. No compiled harness or captured program runs.

```sh
p=research/work-items/RE-008-staking-delegation-json
d=$(mktemp -d work/delegation-json-XXXXXXXX)
for b in first second control; do bash "$p/build.sh" "$d/$b" "$b"; done
python3 -B "$p/census.py" "$d/first" "$d/second" "$d/control" >"$d/check.log"
cmp "$d/check.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2565f90 --stop-address=0x25667de artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2c78f10 --stop-address=0x2c791cd artifacts/node/115/hl-node
```

For regeneration pass --write to the census, then use
`python3 -B "$p/register.py"` and `make catalogue`. The adapter calls
register_census_delta and routes just these two rows to fp-staking
and dep-json-collect-seq.

## Remaining gaps

The out-of-line tree calls compile to five-byte jumps to 520 and
506-byte iterators. The captured callees at 0x2385b20 and 0x23876e0
are 552 and 538 bytes. The time helper 0x2506190 is 306 vs 316 bytes,
and the amount helper 0x2597070 is 258 vs 252. These are separate gaps
even where another build matches a helper. The memcpy GOT relocation
is checked by name, and panic Locations by file suffix and line/column.
Final linking, dynamic implementations, full paths, transitive data,
vtable and unwind placement, and the component denominator remain open.
No identity gate changes. Next test whether sharing the integer formatter
can reproduce the amount helper in the same build.
