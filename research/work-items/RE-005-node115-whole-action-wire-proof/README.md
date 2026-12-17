# RE-005 #3912 — action error arguments and the minimum-supply callback

Linux AMD64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on b7afab26968638c5f50e58fd5f8796fe725a398a plus this packet only.
Static offline analysis. No target execution.

## Observations

The 418-entry dispatcher at 0x46ef710 loads a word and indexes signed
offsets at 0x7d8c1c. In the 13 selected arms, 14 RIP-relative callback
loads populate 16 argument slots for the five leads. Tag 33 also has a
separate second callback. The replay follows pointer arithmetic through
stack temporaries to the fmt::write call and checks argument order against
src/action-wire/src/error_display/messages.rs. Tags 233 and 235 reuse one
callback with opposite +2/+22 order. This establishes use independently of
address proximity. See offline.log for each arm, field and placement.

| Candidate VA | Bytes | Binding |
|---|---:|---|
| 0x4228d20 | 54 | 0x150d0c0 then H160 Debug |
| 0x4228da0 | 54 | direct H160 Debug at 0x5bb78a0 |
| 0x4228d60 | 54 | 0x41d5360 then Formatter::pad |
| 0x46dd780 | 47 | tags 120/121, two congestion/upgrade strings |
| 0x41c68e0 | 39 | tag 241, selector 12 writes Internal error |
| 0x41c8ab0 | 362 | other 12 selectors via table 0x7c639c |

These six unregistered FDEs total 610 bytes. The last is outside the
mapped inventory. Its arm 7 materializes 1.0 and passes the template at
0x445f37 and callback via 0x64e5a68 to fmt::write. The callback 0x44e5c20
is catalogued as an unverified twin of a 20-byte field formatter. Its
slot 0x64e0a78 resolves to f64 Display at 0x1688740. The equal-shaped
0x150d0c0 instead uses 0x64e0b78 to reach H160 Debug, then the LowerHex
adapter at 0x5bb77d0 and slot 0x64ec1a8 to 0x5bb7fe0. The two reconstructed
51-byte wrappers and 20-byte 0x41d5360 are already foundation windows.
The verifier checks the catalogue body digests of the library endpoints.

## Method and limits

The verifier checks the signed PC-relative start and range in .eh_frame
at each indexed FDE. Independently written Rust models the observed
calling shapes. It compiles three libraries with rustc +1.95.0 -O and
compares entire sections against those extents. Nine compiled function
bodies total 732 bytes, zero raw equal, 592 equal outside relocations,
140 raw differences, zero differences after placing 35 four-byte PC32
or GOTPCREL operands using S+A-P. No other mask. It also verifies all 12
table relocations and all referenced object strings. Repeated literals
use the observed borrow string pool, Internal error and the shared c000
template use explicit placements. GOT locations and local placements
are target-informed hypotheses checked against RELATIVE addends, compiler
symbols and the complete resulting code. This is not blind link prediction.
A swapped RELATIVE addend in a copy of .rela.dyn must fail even with
unchanged text.

The Rust type and crate names are inferred. The two-way selector models
valid booleans only. The sink models the leading writer pair, with dynamic
vtable +24 destinations still runtime-dependent. Hash20 Debug is a semantic
stand-in for the external primitive, excluded from the nine comparisons.
The initial all-literal fallback missed selector 7 (198 vs 362 bytes).
Direct formatting through dyn Write gave 349 bytes and a virtual call.
The explicit fmt::write helper and local amount reproduce the observed
ordering. A u8 reason selector also differed in register scheduling.

At the tested snapshot, the mapped packet's 4,875 extents join to 4,127
action-wire windows including dependencies, 82 other-component windows
and 666 absent starts. Another 293 action-wire starts lie outside it.
Neither set defines ownership. The historical 1,160 outbound callees
require fresh attribution, including shared dependencies and indirect
calls. Eleven supplied leads remain unproved here. No complete denominator,
whole-module identity, final ELF link, or gate change is claimed.

## Evidence

- Change types: non-ui
- Test results: From the repository root with work/index/node-115-fde.tsv present, run the commands below. The compiler steps run inside verify.py. Catalogue counts in offline.log are snapshot-dependent.
- Proof of change: Six missing callback bodies and three previously compared helpers reproduce with all placement checks. The supplied corrupt relocation is rejected.
- Runtime logs: [RE-005 #3912 offline comparison](offline.log) for the digest above. No hosted CI or full suite claimed.

```sh
p=research/work-items/RE-005-node115-whole-action-wire-proof
make doctor
make verify
python3 "$p/verify.py" > work/whole-aw-replay.log
diff -u "$p/offline.log" work/whole-aw-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
