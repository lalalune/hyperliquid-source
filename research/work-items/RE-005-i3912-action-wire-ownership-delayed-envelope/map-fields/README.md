# RE-005 #3912 delayed JSON map fields

Action-wire, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base b6d630bff3bc13168b74130e24bb48e812ec860c.
Independent MIT implementation in src/node115-signed-action-four-field/src/delayed_json.rs.
Previously only sequence framing was implemented in this reader (52 tests).

## Reproduce

From repository root run
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/map-fields/replay.sh`.
[Offline log](validation.txt) contains input hashes, tools, default locked
debug build, tests and static Capstone x86-64 output. Only compiled Rust
reconstruction runs. Scratch files go under work/ and Cargo target/.
Parent check.py revalidates the field tables, immediates and switch.

## Evidence

The log includes ELF VAs, bytes, FDE body hashes and selected branches.
Vector call 0x2676091 enters 0x1f5ab90. After key availability ends at
0x1f5acca, tests at 0x1f5b57c, 0x1f5b587, 0x1f5b8a5,
0x1f5b8b9 and 0x1f5bc2d prioritize user, action, id, is_frontend and
broadcaster. The apparent fallback at 0x1f5b5af calls the entire
0x2bd6070..0x2bd60ba helper. It passes the missing-field format at
0x4325c4 to 0x2e31fb0 and unconditionally stores error tag 0xe2 plus
the returned pointer. Thus the check at 0x1f5b5c4 cannot take a default
action on normal return. Unseen expiry becomes absent at 0x1f5bc97.

Duplicate branches lead to six field arguments and format 0x43351a
before value processing. The expiry guard at 0x1f5b0d8 only admits
sentinel 2. See parent for null tag 0. Unknown fields call 0x1d75560
at 0x1f5afca and resume on zero.

## Implementation and comparison

MapFields accepts decoded key bytes and delegates colon/value or skip
to the caller. A manual branch model reads duplicate destinations and
missing-field literals from #115 and compares Rust callback traces and
first errors. All 64 subsets, 192 duplicate extensions, 720 permutations
and 47 single-position spelling changes with repeated unknowns agreed.
Initial control expected only 16 changed subsets after swapping the first
two missing checks. Another 37 spelling cases also omit both. Replay
detects all 53 differences. No change to Rust for that correction.

## Results and limitations

54 tests passed, 1023/1023 static cases agreed. Baseline make doctor passed.
Baseline make verify failed at the src/node115-agent-erase-state/nonce.rs
packet digest and catalogue-check reported overlapping target windows.
No edits there. No linked identity, two-build comparison, masks, registration
or gate claim. Reader excludes native ABI, cleanup, key escapes and child
internals. Next recover object separators and syntax precedence.
