# RE-002 #3929 · log4rs rolling policy at the #115 caller

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `eaaf1086bdb50388144b27258334bf68aa187587`. Foundation / vendored-crates.
Which concrete trigger, threshold and roller reach the call at ELF VA 0x15a4ab4?

## Observations

The verifier reproduces all seven unversioned paths in RE-002-node115-vendor-inventory
and the first file offset 0x436c68 and occurrence count in RE-002-build-provenance.
No z_forks/log4rs/ marker was found. The Wave 6 w6_log4rs_chrono_hyper16
probe pins 1.3.0 without defaults. That pin is a comparison input only.

The earlier hashbrown-writer-dispatch-raw and log4rs-compound-roll-policy packets
identified compatible methods. This replay connects them at one materialization
site. See [offline.log](offline.log) for nine FDE bounds, hashes, table words,
RIP references and instruction bytes. Addresses below are ELF VAs before ASLR.
The verifier checks the indexed start and extent against each .eh_frame record,
decodes the full ranges and follows direct normal CFG edges with calls returning.

* From 0x15a3b90 a path reaches 0x15a49fb. The three calls via rbp
  (GOT 0x64df480 to 0x6355830) request 8, 32 and 32 bytes. On successful
  returns the first receives 0xc800000 at 0x15a4a15. The first two pointers
  and their tables at 0x63ffcb8 and 0x63ffce8 occupy rsp+32 through rsp+63.
  Two vector copies install those pairs into the third object. The caller
  passes it in rcx with 0x63ffc28 in r8 to 0x156f680, which saves both.
* R_X86_64_RELATIVE addends link the trigger Debug slot to SizeTrigger/limit
  references and the roller Debug slot to FixedWindowRoller. The outer +40
  method at 0x4751320 jumps through the first pair's +40 slot to 0x159ecd0
  (false). Its +32 process method at 0x4751330 calls the first pair's +32
  slot at 0x4751350. The callee 0x159ece0 compares unsigned file+24 against
  receiver+0 and writes SETA to result+1 with success tag zero. The false
  branch at 0x4751366 bypasses the second pair's +32 dispatch at 0x4751397
  to 0x473a740. Thus this construction selects a post-process trigger with
  estimated length strictly above 209715200 bytes. Equality does not roll.
* Correction to RE-002-node115-log4rs-roller-debug-layout's offset labels.
  Follow the pushes at 0x159eb29 in reverse argument order. Compression
  uses r10 (+32, zero-sized), base uses r14 (+24), count uses r12 pointing
  to the saved rcx (+28 field address). A 32-byte receiver cannot contain
  a u32 count at +32. Roll tests the +28 dword for zero at 0x473a757 and
  reads +24 at 0x473a7d7. Released Rust layout agrees. Enabling gzip alone
  instead gives a one-byte enum and 40-byte receiver, independently supporting
  the no-gzip interpretation in RE-002-node115-log4rs-roller-gzip-feature.

## Evidence

- Test results: On the base above make doctor and make verify passed. Replay from root with the existing FDE index. The first command is only for a missing public input.
- Proof of change: The 18-byte trigger and three-byte is_pre_process match complete compiled sections with zero relocations and no masks. Changing SETA to SETAE in a copy fails comparison. The source harness checks four estimates and rejects the gzip layout.
- Runtime logs: [Static offline replay](offline.log). Only the new Rust test ran. No captured code executed.

```sh
curl -sSfL https://static.crates.io/crates/log4rs/log4rs-1.3.0.crate -o work/log4rs-1.3.0.crate
p=research/work-items/RE-002-node115-dep-vendored-crates-log4rs-proof
python3 -B "$p/verify.py" >work/log4-replay
cmp "$p/offline.log" work/log4-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier checks the archive SHA-256 before extracting MIT OR Apache-2.0
definitions into ignored scratch. It compiles the released trigger impl,
length accessor and struct/enum definitions with rustc +1.95.0, edition 2018,
-O and overflow checks, without background rotation. The file prefix, trait
and pointer-sized error substitute are harness assumptions. No full Cargo
graph, exact release, absence of private patches or original flags established.
Only 0x159ecd0..0x159ecd3 is a new unregistered candidate in this comparison.
Its generic zero return requires the table context. No coverage credit taken.
The constructor and roll bodies were not rebuilt. Allocator internals, downstream
policy retention, configured count, remaining helper relocations and runtime
activation remain open. Next trace the saved pair through the callee's success path.
