# RE-010 #3919 · Modify admission dispatch and counter writes

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested tree based on `2f595b75da23335a110a9ba310425353710f28f2` with this
packet and the admission module. Use `git log -1 --format=%H -- "$p"` at
the submitted revision to identify the packet commit.

## Observations

The caller at 0x555fc0a targets 0x5591630. The verifier reads three FDEs
directly and checks the 326 decoded instructions of the middle FDE for
internal branch boundaries. See selected.asm for raw bytes and operands.
S is entry RSI, T is the return from 0x582c0a0. After lookup/default
selection the class is a zero-extended byte at object+0x3c.

* At 0x559169c class 4 alone takes the S+0x7b8 bit test. Other classes
  use S+0x7b9. A set low bit goes directly to 0x5591849 in either case.
  With that bit clear class 4 enters 0x55916ba. For the others the
  unsigned compare at 0x559183f feeds **both** JAE and the distant JNE at
  0x55918d1. Values below 2 go direct, above 2 join the window path,
  and only equality continues at 0x55918d7.
* That equality path loads a qword via saved R9 but compares EAX unsigned
  against 2. The detour at 0x559190d requires low dword >= 2, odd
  S+0x4e1f, even entry RCX and nonzero full R8. Otherwise it goes direct.
  Calls to 0x55806e0 at 0x559195a and 0x5591a42 bracket 0x559d110 at
  0x55919ec on normal continuation with the second leg enabled.
  The second leg requires a **fresh byte equal to 1** at 0x55919f1.
  The first leg tests only bit zero. A raw 3 distinguishes the predicates.
* Both window calls use RELATIVE slot 0x64e5130. OR/JE at 0x5591745
  leads to 0x186 rejection on two false returns. Otherwise INC and CMOVE
  with -1 saturate T+0x30 and S+0x1618 independently before the mode
  test at 0x5591782, the index bound and any placement result.

## Scope and inference

The dependency-free crate previously ended at update_pair in lib.rs.
PackedTime, update and update_pair retain their original semantics and
zero-period guard. admission.rs adds route selection, a separate post-call
predicate and Admission::apply for resolved windows and disjoint counters.
Transfer and reverse are inferred names following the placement-accounts
packet. Raw byte cases do not imply producer reachability. Lookup, actual
transfers, helper failures, unwind, placement and later rollback remain
outside this API. The prior modify-window-admission packet covers the
timestamp conversion and rejection arm. This adds no compiler identity
or registration claim. The catalogue already registers 0x420bdc0 under
foundation. 0x5591630 is a partial semantic lead only.

## Evidence

Change types: non-ui

Test results: See offline.log. Replay from the root with Capstone 5.0.7,
pyelftools 0.32 and Rust 1.95.0.

```sh
p=research/work-items/RE-010-node115-part-exchange-10-proof
s=src/node115-modify-window-admission
mkdir -p work
make doctor
make verify
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test --release --offline --locked -j2 --manifest-path "$s/Cargo.toml"
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The static oracle uses manually interpreted conditions
and decoded taken/fallthrough addresses pinned by the disassembly.
It compares the compiled Rust probe across 256 classes × 64 flag/index
combinations × three descriptor words, every reloaded byte, and four
window outcomes × nine counter pairs. It checks both updated window counts.
The oracle is a bounded reading of instructions, without target execution.
Two independent in-memory mutations change JNE to JE and CMOVE to CMOVNE
after digest validation. During initial snapshot extraction a scratch
writer overwrote its baseline on mutation and accepted the change. The
clean snapshot was regenerated from the original ELF only. The committed
verifier reads a fixed snapshot and rejects both corruptions.

Runtime logs: offline.log and selected.asm contain the offline comparison,
Rust checks and instruction evidence. No target code ran.
