# RE-010 #3914 · Chain set selection across L1, staking and Once

Linux x86-64 #115 ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Change type is non-UI. Only this packet changes. The bounded question is whether
one independently compiled Rust object can account for the outstanding
selector displacements, including the actual lazy payload layout, dispatch
through staking and both Once callback bodies.

## Observations

| FDE start | registered owner | catalogue raw | new object raw | after placement | text fields |
|---|---|---:|---:|---:|---:|
|0x46f3fc0|l1-shared|180|164|240/240|19|
|0x46f40b0|staking|73|73|109/109|9|
|0x46e7e30|foundation|74|66|78/78|3|
|0x46dc4d0|foundation|70|66|78/78|3|

These four existing windows are candidates for raw comparison upgrades
(+108 agreeing bytes against 397/505, zero new extent). The earlier
RE-001-i3914-l1-shared-relocations placed some fields. The earlier
RE-010-node115-action-logic-byte-matches used a 64-byte stand-in.
Here the BTreeSet payload occupies 24 bytes, followed by the Once state
at +24. The two compiled callbacks both call through [rbx] and store the
24-byte result. Each FDE's signed initial PC, length, CIE and CFI agree
with the Rust object allowing only trailing DW_CFA_nop padding for CFI.
No text bytes are masked. Capstone checks instruction boundaries, direct
jump destinations and the compiled table's four landing sites.

Three calls at 0x2c68da5, 0x55f3f45 and 0x55f42bd reach the staking
entry through 0x64e7e80. It selects the extended set on tag 3 and
tail-dispatches through 0x64e5be8 otherwise. The base switch takes
tags 0/1/2/3 to panic/Sandbox/Testnet/Mainnet respectively. The
compiled jump table supplies the four PC32 addends. Exactly one aligned
.rodata table satisfies all four equations. The tag and initializer names
follow src/l1-shared/src/chain_ext.rs and RE-015-node115-chain-set-selectors.

## Placement and limits

* select.rs compiles only to ET_REL. Each external Rust initializer is
  an ABI boundary. Follow the static's R64 reference through its compiler
  forwarding shim to the named declaration. Bind that role to the separate
  registered initializer FDE by digest and locate its unique RELATIVE slot
  in .data. Compare the full 32 file bytes. The six-byte object shims are
  excluded from the code count. Their roles bind to target initializers
  directly, without a claim of separate target shims.
* Bind the ordered vtable pair from two registered helper starts via
  RELATIVE records and the object's R64 offsets. Compare all 40 file bytes.
  The ordered roles are an inference since the two compiled helpers have
  equivalent code. Resolve standard GOT slots by exact compiler symbol
  labels, FDE hashes and unique RELATIVE addends. The wrapper uses an
  external declaration of the base symbol to model a separate call boundary.
* Location metadata uses the observed chain_ext.rs 109:29 in place of the
  probe source position and the captured rustc source prefix for once.rs.
  The chain record is unique. Each std coordinate has 41 matches, so predict
  the first matching record after the independently located vtable.
  The initial unique-literal hypothesis failed. Of two occurrences of
  "invalid chain", predict the nearest to the switch table. The other
  begins "invalid chain ID". These are layout hypotheses tested against
  held-out text, not global linker rules or source metadata identity.
* verify.py computes all 34 PC32 or GOTPCREL values as symbol or slot
  plus addend minus field VA before comparing the four bodies. offline.log
  records unmodified object hex, field offsets, symbols, addends, predicted
  little-endian bytes, helper anchors and CFI. Swapping two real parsed
  .rela.dyn initializer addends in memory after authentication causes eight
  mismatches. The opt-level 2 exploratory selector measured 231 bytes
  and failed the extent requirement. Level 3 reproduced 240.

## Scope and replay

At initial revision f9da05f51bbdb6ffc24375b003743eac78660f8a, joining the
229 mapped inventory rows to byte-coverage windows by both endpoints
gave 135 shared, 44 other implementation, 16 dependency and 34 absent.
417 of 552 registered shared windows lay outside that snapshot.
All seven supplied FDE leads had zero overlapping comparisons there.
These are reconciliation counts only. In particular the staking wrapper
is a consumer even though mapped alongside shared code. The independent
chain Location, switch, lazy statics and incoming calls support this
bounded selection path. Ownership of the remaining mixed contexts and
outbound edges still needs review. The initializer interiors, transitive
std calls, original types, production graph and whole ELF remain open.
No runtime test, denominator, registry or gate change.

From repository root, with the authenticated artifact and FDE index present,
run the following. The verifier invokes rustc +1.95.0 --edition=2021
--crate-type=lib -O --emit=obj select.rs twice and compares both objects.

```sh
p=research/work-items/RE-010-node115-close23-l1-shared-proof
python3 "$p/verify.py" >work/close23-shared.log
diff -u "$p/offline.log" work/close23-shared.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

make doctor passed. make verify initially failed on the pre-existing
src/node115-agent-erase-state/nonce.rs digest and passed after Boat
synced ef3b0818fe1b3f963df9f7fe05246c92dde32796. No repair in this packet.
Final packet replay base 8833ec0d4ced1464d27f3c704c078e0b3067a8c1.
