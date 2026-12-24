# RE-002 #3929 · cfg-if and the Linux getrandom fallback in #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base tested at `35e1f98ed210f6f29a098700b47c42a10d8479a0`.
Worker local23-cfg-if. Non-UI static evidence only.

## Result for integration review

Candidate upgrade for foundation / vendored-crates `node115-vendor-17718f0`,
[0x17718f0, 0x1771bdc). The 748-byte source section has 640 raw equal bytes.
All 108 differing bytes are in 27 four-byte ELF relocations. The prediction
matches 748/748 without masks, SHA-256
`c39ac07fd19059df50259545dcd8a007489d59283eab2dc1024a04032c34896f`.
The prediction hex in [offline.log](offline.log) is generated before the
body comparison. No new denominator, helper or gate credit. No registry edit.

The [previous link experiment](../RE-002-node115-rand-link/README.md)
excluded this row because its only passing mutex placement depended on the
measured hash. The [operand map](../RE-002-node115-rust-entropy-bindings/README.md)
observed destinations from the measured instructions. Here the source object
hash agrees with the earlier object and all addresses come from outside the
measured body. The prior trials are used only to check the initial candidate
set. Neither the trial verdicts nor the operand map supply addresses.

## Source and feature observations

The locked net-utils profiled-lock build uses the local Cargo.toml patch
`src/net-utils/vendor/cfg-if-1.0.5` (MIT OR Apache-2.0, VCS metadata
`8b0a2b0fc1fa3b3741b9e72895f390cf499fe36f`, no features).
The log records local manifest, library, lock and selected backend hashes.
The macro has two direct consumers in this graph, parking_lot_core 0.9.12
and getrandom 0.2.17. This proof follows the latter through rand 0.8.5
and rand_core 0.6.4 (os.rs imports getrandom). In getrandom src/lib.rs
lines 237–307 the cfg_if! chain selects linux_android_with_fallback.rs
for Linux x86-64 with std enabled and linux_disable_fallback absent.
The Cargo dep-info and fingerprint confirm selection. The two direct
rustc builds reuse Cargo's cfg_if and libc 0.2.191 externs. The default
case reproduces the Cargo section. Adding linux_disable_fallback alone
selects linux_android.rs, 140 bytes with only syscall and __errno_location
relocations. It cannot explain the measured fallback and its file calls.

The [inventory](../RE-002-node115-vendor-inventory/README.md) and
[build provenance](../RE-002-build-provenance/README.md) share this digest.
A fresh ELF search finds neither direct crate under z_vendor/ or z_forks/
for cfg-if and getrandom. The compiler version agrees with the embedded
1.95.0 lead. Local VCS metadata does not authenticate an upstream archive.
The body supports fallback behavior for this build. It cannot distinguish
macro releases, other expansions producing identical code, private edits
elsewhere, original lockfile, std selection or exact historical flags.
The registered label already notes identical bodies. No separate cfg-if
runtime function or captured net-utils identity is inferred.

## Independent placement and limits

* As in the earlier bounded search, assume the two 8-byte all-ones
  writable sections are adjacent in compiler order. Of two aligned pairs,
  0x64ffc30 is written by a separate 39-byte mask computation at 0x63b6e90.
  The store at 0x63b6eaf and reference to its neighbor at 0x634edb5
  exclude that pair under private storage non-aliasing. HAS_GETRANDOM and
  FD therefore occupy 0x64f06b0 and 0x64f06b8.
* Retain the prior early BSS interval ending at 0x64fff20, checked against
  a RELATIVE anchor. Starting at .bss and excluding anchored bytes gives
  the same eleven aligned candidates for the compiler's 40-byte MUTEX.
  Independent xadd, load and store sites exclude overlaps at 0x64ffe58,
  0x64ffe80 and 0x64ffe88. Two [foldhash peers](../RE-002-node115-hashbrown-seed-link/README.md)
  load or combine the same GOT slot at 0x64dfa78, relocated to 0x64ffe90.
  Three vector stores cover offsets 0–47 and atomic state occupies +48.
  This excludes starts through +48 without assuming ownership of padding.
  The [CPU feature cache](../RE-002-i11391-cpu-feature-census/README.md)
  load at 0x2e57645 occupies 0x64ffef0. Only 0x64ffec8 remains, ending
  exactly at that cache. This uniqueness is conditional on the interval,
  object order and disjoint storage. No global BSS uniqueness is claimed.
* Eight named GLOB_DAT slots resolve 16 GOTPCREL fields. Two unique
  NUL-terminated device names and nine private storage references resolve
  eleven PC32 fields. Each computed word is destination + addend − field VA.
  The source bytes between fields are preserved. Three external indirect
  calls at 0x5bb93a4, 0x5bb987c and 0x5bbba80 share the unique RELATIVE
  slot for this entry. Dynamic resolution and runtime paths remain open.
* The FDE index locates the actual .eh_frame record at 0xcce238.
  Its signed PC delta and range identify the whole section. The CIE matches
  and 64 object bytes following the range agree, with four extra zero bytes
  in the target. Record length, CIE distance and relocated PC are separate.
  Recursive branch traversal reaches 196 of 202 instructions with only
  six NOPs outside the graph. Calls are treated as returning.

## Offline replay and tests

Only this README, verify.py, offline.log and MANIFEST.sha256 are added.
From the repository root with the indexed authenticated ELF, Cargo/rustc
1.95.0, GNU ar, Python, Capstone 5.0.7 and pyelftools 0.32 run

```sh
p=research/work-items/RE-002-node115-local23-cfg-if-proof
mkdir -p work/local23-cfg-if
python3 "$p/verify.py" > work/local23-cfg-if/replay.log &&
cmp "$p/offline.log" work/local23-cfg-if/replay.log &&
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The log includes both compiled cases in hex, relocations, compact xrefs,
CFG, unwind and raw differences. Separate one-bit corruptions of all 27
fields and the entry opcode fail equality. Removing either boundary witness
loses uniqueness. Flipping a displacement bit in the external cache load
leaves two mutex candidates. The captured ELF is never executed.

Baseline make doctor passed. The first make verify hit a shell timeout
during packet verification. A longer rerun passed 16,181 manifests and
125,876 entries. Cargo emitted vendor warnings. The packet replay is the
focused check for this evidence-only change. Full suite and hosted review
remain with integration.
