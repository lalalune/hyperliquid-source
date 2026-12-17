# RE-010 #3914 · AgentTracker pending map and both parent handoffs

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a9424e0cb906adf851018ab8d7a2bc709e681d4a.
From repository root run
`bash research/work-items/RE-004-node115-nonce-key-decode/pending-map/replay.sh`.
Only reconstructed code executes. offline.log includes versions, source,
lock and body digests, readelf FDEs and selected Capstone bytes at ELF
VAs (subtract 4096 for text offsets). The prior pending-element replay
checks the inner set with the current Rust, including locked offline
tests, Clippy, formatting and release build.

## Evidence

Object 0x1ed1877 and positional 0x1ed2e87 both call 0x1e33cd0.
After guarded array open, 0x1e33d95 supplies first=true to 0x2b4e850.
The loop calls 0x1dd1000. Presence, pair open, key via 0x1e3e180 and
value via 0x1e3c060 precede tuple close. The branch at 0x1dd121c
prioritizes body error. Only tag 1 reaches insertion at 0x2b4e9bc.

At 0x26f46f5 the candidate index scales by 56. The two PCMPEQB
comparisons use bytes 32..48 and 48..52. MOVD clears the upper lanes.
PAND and PMOVMSKB require all sixteen bits. The miss path appends
and clears ECX. The hit at 0x26f4955 exchanges the 24-byte set and
returns one at output+8. The caller reads this through R12-8 (rsp+d0),
loops on zero and otherwise drops the old set and constructs the
13-byte duplicate key error from two overlapping stores. No local
replacement escapes. This differs from equal inner pairs collapsing.

## Comparison and limits

Previously the fifth field required a whole-value callback. In
src/node115-nonce-key-decode/sequence/pending.rs read_state now returns
both insertion-ordered maps and propagates pending errors. 22 debug and
release tests passed. The release probe exercises both forms with nonce
values 7 and 9, suffix consumption, two calls to convert identical inner
values even for duplicate users, and error precedence. 10,748 static
cases agree (20 positions times 256 bytes, three malformed second
values and depths 5 through 255, each in both forms). Ignoring the last
four or first sixteen bytes changes 2,040 or 8,160 results. Accepting
repeated user keys changes 40.

Sibling values use a single zero fixture. Text x maps to synthetic
comparison words. No native hash table layout, allocation failure, error
cursor, unwinding, two-build or machine match, masks, registration or
gate claimed. Next resolve conversion 0x26f99a0..0x26f9afe including
0x1620be0 and GOT 0x64e1260.
