# RE-002 · ABCI apply flag: LocalKey accessor 0x150bff0

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis of the target and of independently compiled code only. No captured executable ran.

## What the evidence shows

0x150bff0 (17 bytes) had no window; the owner table listed it as a sysroot:std lead (rule callers-dependency). It is mov rax,fs:0; lea rax,[rax-0x638]; ret: the FnOnce::call_once of the inner closure that thread_local! generates for a const initializer, returning the address of the slot. The registered ABCI DEPTH key 0x150bfd0 (RE-009-node115-abci-execution-edges) is the same code for TP-0x640, 8 bytes away.

Its six direct calls all sit in three uncompared 224-byte wrappers, 0x2774590, 0x56185e0 and 0x56186c0. Each wrapper loads r15 = -0x638, checks and sets the byte at fs:[r15], runs a lazy Once, calls one ABCI apply function and clears the byte through 0x150bff0 on the normal and the unwind path. The apply functions are 0x2d23610, 0x5a04e40 and 0x5a06600, which RE-009 identifies as the apply bodies that update the DEPTH word. So the slot is a one-byte flag of the ABCI apply path, and the window is registered under component abci with dependency rust-std, like 0x150bfd0. [tls_scan.py](tls_scan.py) finds one more reader of the flag, at 0x150b3b4 in the uncompared FDE 0x150b310 (1,951 bytes).

[key.rs](key.rs) declares a const thread_local Cell<bool> in a binary crate. [build.sh](build.sh) compiles it with rustc 1.95.0, opt-level 3, overflow checks, relocation-model pie, one codegen unit, as an object. Position-independent executables use local-exec TLS, so the object already has the lea form with an R_X86_64_TPOFF32 relocation; no relaxation is normalized.

[key_check.py](key_check.py) verify (output in [offline.log](offline.log)): 13 of 13 non-relocation bytes are equal (raw-equal 13/17), one-bit changes of each are rejected, the TPOFF32 value in the target is -1592 against -1600 for the DEPTH key, and the six calls and three apply calls are checked as listed above.

## Registration

One new window, 17 bytes, relocation-qualified, research/byte-windows/abci-apply-flag-key.json. The TLS offset is read from the target, not from a linked rebuild.

## Not shown

The flag type is inferred from one-byte loads and stores of 0 and 1; the accessor bytes do not depend on it. The name of the thread_local, the Once and the three wrappers themselves stay unmatched. The wrappers carry std locations in the owner table but are ABCI code.

## Replay

    bash research/work-items/RE-002-node115-abci-apply-flag-key/build.sh work/abci-apply-flag-key
    python3 research/work-items/RE-002-node115-abci-apply-flag-key/key_check.py build work/abci-apply-flag-key/key.o
    python3 research/work-items/RE-002-node115-abci-apply-flag-key/key_check.py verify
