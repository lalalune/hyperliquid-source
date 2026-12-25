# RE-015 #3909 — Chain Debug trait objects in gossip configuration

Component `constants`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e`. Non-UI, static only.
This packet adds a verifier, raw log, this report and a relative checksum manifest.

## Question and prior evidence

Does the dependency-free `src/global-constants/identity/chain_debug/gc/Cargo.toml`
child reproduce the actual trait objects selected by two distinct callers?
The child derives Debug for Chain. The adjacent app is a link probe. Its two
coercions force both methods into the build. Neither the app nor its println
is a proposed production caller.

RE-012-node115-gossip-config-field-types observed the field, and
RE-012-i3927-validator-gossip-fallback identified the mismatch assertion.
RE-015-node115-chain-debug-564d360 and RE-008-node115-chainname-debug-forwarders
already describe the methods and vtable shapes. RE-015-node115-chain-name-tables-data
covers the tables. The additional result here is a linked comparison of the two
trait objects themselves from the assigned child, including their distinct
relocated methods and the routes from the node callers. No catalogue data window
overlaps either half-open range below at the tested base.

## Observations

All addresses are ELF VAs. Coordinator candidates in `.data.rel.ro` follow.

| Node range | Probe VA | Size/align | Node RELATIVE at +24 | Probe RELATIVE at +24 | Raw equal |
| --- | --- | --- | --- | --- | --- |
| 0x64ab570..0x64ab590 | 0x50cc0 | 1/1 | 0x564d360 | 0x16fc0 | 32/32 |
| 0x64b8458..0x64b8478 | 0x50ce0 | 8/8 | 0x57d15b0 | 0x16f80 | 32/32 |

Both have zero drop and zero method bytes before relocation. There is no data
mask. Each probe LEA resolves by PC32 to its object, and its retained R_X86_64_64
method relocation agrees with the dynamic addend. The probe uses one shared name
pointer table where the node uses two distinct placements.

* The registered gossip formatter (413/462 raw equal in the catalogue) forms
  the address of byte +0x42 in rdx, saves it at rsp+0x38 and stores the first
  vtable immediately after it via 0x5656a7b. The third field call at 0x5656b40
  passes that pair via rcx with the five bytes `chain`. Slot 0x64dfad0 resolves
  to DebugStruct::field, 0x167d950.
* The assertion wrapper (45/51 raw equal in the catalogue) saves rsi and rdx
  in separate stack cells and takes their addresses. The LEA at 0x5a5d3d4
  supplies the second vtable to **both** rdx and r8 before the terminal call
  through 0x64e1810 to core assert_failed_inner, 0x1680d35.
* The verifier decodes actual .eh_frame entries for both callers and both
  methods, checks instruction extent and branch destinations, and follows
  the straight-line paths to these calls. The methods load a byte directly
  or through one extra pointer, scale by eight and tail-dispatch through
  writer slot +24. The resolved entries spell Local, Sandbox, Testnet, Mainnet
  in that order. The generic reference symbol alone would not identify Chain.
* Probe versus node method equality is 37/44 and 40/47 raw. The only fields
  allowed to differ are two PC32 operands per method at offsets (9,20) and
  (12,23), four bytes each. All 36 and 39 other bytes agree respectively.
  The log retains the hex, ELF relocation values and actual unequal offsets.
  The control replaces the parsed value-method addend with the real reference
  addend while leaving the raw object unchanged. The method check rejects it.

## Replay and limits

Run from the repository root with work/ present. Python with Capstone 5.0.7
and pyelftools 0.32, rustc +1.95.0, existing workspace lockfile, release
ThinLTO with overflow checks. The verifier invokes offline cargo rustc with
two jobs and --emit-relocs in a fresh temporary directory. Neither ELF runs.

```sh
p=research/work-items/RE-015-node115-nested-constants-043-proof
python3 -B "$p/verify.py" >work/043run
cmp work/043run "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two fresh builds gave identical logs. `make doctor` passed.
`make verify` passed during the final pre-manifest run (15981 manifests,
124884 entries). Boat auto-sync advanced HEAD between commands. Earlier runs
on 7d2f6c337a and 9db3ecb8ae failed on the unrelated
src/exchange/src/perp_trade_limits.rs packet digest. One intermediate run timed out.
Full suite and integration are deferred to the reviewer.

The type and helper names are inferences supported by the probe, prior caller
evidence and registered helper identities. This checks the selected edges,
without reconstructing the surrounding callers or proving a concrete writer,
runtime output, complete unwind equivalence or whole-node identity. No new
code membership, registry edit, gate or completion credit is claimed.
