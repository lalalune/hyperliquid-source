# RE-015 #3921 · Info route clone and response future placement

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8833ec0d4ced1464d27f3c704c078e0b3067a8c1`. MIT packet.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) predicts all 20 formerly masked fields of two Tower methods from other code and ELF data. It follows six exception edges and tests a coherent wrong-service substitution.
- Test results and runtime logs: [offline.log](offline.log) contains both unmodified object bodies, target hex, individual placement equations, LSDA and rejected controls. Static only. Neither node nor the probe executable runs.
- Only this README, verifier, log and relative MANIFEST.sha256 change. No registry or gate edit.

Replay from repository root on Linux AMD64 with the #115 FDE index and cached lockfile inputs.

```sh
p=research/work-items/RE-015-node115-close23-info-api-proof
python3 "$p/verify.py" >work/close23-info-replay.log
cmp "$p/offline.log" work/close23-info-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The initial offline build lacked Tower. Cache preparation used
`cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-axum-route-service/probe/Cargo.toml --target x86_64-unknown-linux-gnu`.
The verifier invokes Cargo offline with two jobs, release ThinLTO, the existing
split-state probe and saved objects under work/ci23/target. Its direct inputs
include the [RE-002 probe](../RE-002-axum-route-service/probe/), with Tower
0.4.13, Axum 0.6.20 and modeled captures. No prior destination list or saved
machine code is used to generate the predictions.

## Observations

[RE-002](../RE-002-axum-route-service/README.md) already compared fixed
bytes and recorded decoded destinations. This test obtains placements before
reading either method's code. It parses the fresh object symbol extents,
relocations and table references. For each RELA field it compares the signed
little-endian value of destination + addend - field VA, using the GOT slot
for GOTPCREL and local function or PLT entry for PLT32. All addends are -4.
Every other byte is compared verbatim. No masks or code writes.

| Complete target FDE | Raw object equality | Fields | With placement |
| --- | ---: | ---: | ---: |
| clone_box 0x2e33360..0x2e3340c | 148/172 | 6 | 172/172 |
| MapFuture call 0x2e4c860..0x2e4c9bb | 291/347 | 14 | 347/347 |

1. The constructor at 0x2dd6b50 supplies the 40-byte service table via
   0x2dd6b97. Its cleanup call agrees with slot zero. The object's +32
   and +40 relocations name call and clone. The corresponding dynamic
   RELATIVE entries give the two target starts.
2. The separate RPC service at 0x2e4c690 supplies the outer 32-byte
   response table and Result::Ok address. Its destructor call agrees
   with that table. The 66-byte Ok object also agrees directly. Constructor
   and RPC calls independently agree on three GOT slots and _Unwind_Resume.
   The verifier checks their RELATIVE addends and the named PLT import.
   The memcpy GLOB_DAT is unique.
3. The [batch 10 handler](../RE-015-node115-info-api-identity-batch-10/README.md)
   is pinned by its full 10,179-byte digest. Exactly one RELATIVE pointer
   to that poll has the compiled 1,760/8 size and alignment immediately
   before it. This selects 0x6452f58 independently of the call's LEA.
   Each compiled table's drop relocation binds its own cleanup symbol.
4. The verifier checks actual .eh_frame ranges and LSDA pointers, complete
   instruction decoding, local jump boundaries and object LSDA equality.
   On the call path the 1,760-byte allocation error site at 0x2e4c975
   routes to 0x2e4c9a2 and drops through 0x2e04bc0. The 32-byte error
   site at 0x2e4c987 routes to 0x2e4c98f and drops through 0x2dfd210.
   Clone allocation failure routes to the service destructor 0x2df3380.
   The three cleanup calls have action 1 landing pads calling panic_in_cleanup.

Changing the placement inputs to the RPC future and its real drop together
fails at +190 and +330. The latter is the second byte of the +329 field.
An initial control incorrectly expected its low byte to change. The actual
drop addresses differ by 0x8000. Single-byte corruptions of the target
opcode and first displacement also fail separately for each method.

## Scope and limits

The [map](../RE-015-node115-info-api-mapped-inventory/inventory.tsv)
attributes these slots to the info interface. Foundation owns both registered
windows. At this base an exact (start,end) join of 821 map hypotheses
(639,446 bytes) to catalogue windows found 717 hits, 628 info-api and 89
other components. The remaining 104 (183,054 bytes) comprise 78 owned
hypotheses, 25 callee-only and one vtable slot. These include uncertain
owners and shared dependencies. These counts are diagnostic, without a
module denominator. The generated component summary lists 580 windows
and 278,513 compared implementation bytes under its own accounting.
Of the 16 supplied leads only these two have exact windows at this base.
The extraAgents reader remains a 262/263 extent mismatch. Exploratory
cold annotation, allocation Result and compiler layout trials did not
recover the required reader code. No comparison credit for those trials.

The method roles and handler association are inferences from the compiled
probe, caller and table relationships. Object layout compatibility does
not identify original crate versions or payload types. This is conditional
placement given peer sites, not an independently linked node. Poll and
destructor implementations, transitive allocator identity, full CFI,
exception personality behavior and whole-ELF placement remain outside
this proof. The mapped, built and behavior gates remain accepted and
identity remains open. No new window is proposed.

## Repository checks

`make doctor` passed. `make verify` passed import verification and failed
packet verification on an unrelated digest. The initial f9da05f51b checkout
reported src/node115-agent-erase-state/nonce.rs. A refresh run timed out,
then the tested base reported src/node115-frame-stream/src/lib.rs.
No shared files changed here. Packet validation is isolated above.
