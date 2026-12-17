# RE-002 #3929 Linux x86-64 node #115 Rust OS descriptor conversion

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review baseline b2e0fbe83da214435193396931804cbf71e77480. The question is whether
the two descriptor checks in the Mio candidate resolve to the public Rust
UnixStream conversion, including its ownership cleanup if conversion two panics.

## Evidence

Change types: non-ui

Proof of change: The existing RE-012-unix-socketpair-result-115 records the
descriptor handoff. Catalogue node115-vendor-475b160 reports 175 raw equal
bytes with zero relocation bytes for its comparison. Our independently
authored MIT pair.rs emits **ten** relocations in the same 175-byte FDE.
All 40 displacement bytes differ before linking. All other 135 bytes agree.
The verifier computes each disp32 as destination minus the next instruction
address from the object's RELA type, symbol and -4 addend and a fixed target
layout. All 175 bytes then agree. No captured instruction is inserted.
This supplements the existing comparison. No additional registered bytes.

The direct call at 0x5cfced2 passes type 1. GNU readelf confirms
[0x475b160,0x475b20f), index row 88987. Four local jumps separate the errno
path, two sentinel failures and the result join. Three GLOB_DAT imports
bind socketpair, __errno_location and close. The final PLT jump reaches
_Unwind_Resume's JUMP_SLOT. Both diagnostic sites load the same eight-byte
message and 24-byte location. The object's absolute filename relocation and
the node's RELATIVE writer at 0x6496020 lead to identical 85-byte paths
after sysroot remapping. Line 707 column 61 is the OwnedFd conversion in
library/std/src/os/unix/net/stream.rs. Both panic calls use 0x64df770,
whose RELATIVE addend points to the 52-byte catalogue node115-std-1680bd0
expect_failed candidate. Its hash is checked, its name remains inferred.

The FDE augmentation points to 0x34d5fc. All 20 LSDA bytes match the
object. The ULEB call-site range [0x81,0x9a) has landing pad +0x9c and
action zero. This covers the second diagnostic call only. The pad passes
the preserved first descriptor to close and resumes unwinding. This
supports ownership transfer through std::os::unix::net::UnixStream.
It does not establish the original source spelling or runtime execution.

RE-002-build-provenance's rustc 1.95.0 marker agrees with .comment and
the full 59807616e1fa2540724bfbac14d7976d7e4a3860 path. RE-002-node115-vendor-inventory
covers z_vendor and z_forks. Its unversioned mio entry lists src/event/events.rs.
The OS file comes from the compiler path. Catalogue Mio alternatives
1.0.2/1.0.4/1.2.0/1.2.4 remain indistinguishable here. No fork, private
patch, full std build flags, original lockfile or unique compiler invocation
is established. The installed rust-src file and std rlib hashes pin local
inputs only. Rust upstream uses MIT or Apache-2.0.

Test results: From the repository root with Python 3.12.3, GNU readelf 2.42,
rust-src and the versions in offline.log, run

```sh
p=research/work-items/RE-002-node115-dep-rust-std-os-proof
python3 -B "$p/verify.py" >work/os-replay.log
diff -u "$p/offline.log" work/os-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log contains the static comparison and three rejected
one-bit mutations of actual target slices after digest verification. Neither
ELF nor probe is executed. The verifier uses rustc +1.95.0 --crate-type lib
-O --emit=obj with a sysroot remap. An initial probe computing flags after
array initialization reversed the first store and OR. Without remapping,
the local path measured 119 bytes. A separate offline Cargo -Zbuild-std=std,panic_unwind
attempt stopped at missing hashbrown before compilation. Replay uses the
installed standard library and requires no Cargo resolution.
