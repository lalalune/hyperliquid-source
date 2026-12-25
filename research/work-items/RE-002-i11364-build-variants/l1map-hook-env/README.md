# RE-002 #11364 · Which build preserves both sides of the hook style query?

Foundation, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5ebeac09832162644e9a0bb9143171ad47674297. Static ELF VAs only.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e), use the two existing locked offline ThinLTO harnesses.
The second uses a dummy linker. Only compiler objects are read.

~~~sh
p=research/work-items/RE-002-i11364-build-variants
bash "$p/l1map-visitor-frames/build.sh"
m=research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc_g_std
CARGO_TARGET_DIR=$PWD/work/i11364/peer RUSTFLAGS='-C save-temps --cap-lints allow -C linker=/usr/bin/true' cargo +1.95.0 build --manifest-path "$m/Cargo.toml" --locked --offline --release --target x86_64-unknown-linux-gnu
b=$p/l1map-hook-env
python3 -B "$b/env.py" >work/i11364/env
cmp "$b/env.log" work/i11364/env
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: Resolves the writers packet's excluded +91 byte by comparing a second caller and its actual callee together. Prior registry and unwind results already cover each separately.
- Runtime logs: [Offline replay](env.log) contains raw code, CIE/FDE, LSDA, decoded sites, hashes, operands and negative build.
- Test results: Repeated replay matches two complete FDE bodies, both header entries and one LSDA. Reject low-bit corruption at each of 463 fixed bytes and each LSDA byte. Only 23 four-byte relocation fields excluded in 555 bytes. Compare position-dependent unwind fields by referent.

## Observation and interpretation

The default hook at 0x5c9b059 calls through the slot at field +42.
At 0x5c9af30 the visitor build puts the key address in RSI and
the rsc_g_std build and target use RDX. Both have identical caller
frame semantics and no LSDA. The direct call at +96 lands at
0x5c81950. Its +11 saves the corresponding register in R14 in each
build. The visitor closure has a local name, the other an LLVM
suffix. This supports a build-dependent internal ABI. Which specific
optimization caused it remains unknown.

The visitor closure tail-jumps to wake at +226 after a second
epilogue. The target and rsc_g_std call at +221 and jump back to
+184 to return the saved result pointer in RAX. The 306 to 303
byte change also changes CFA instructions and shifts both landing
pads from 248/300 to 245/297. Allocation failure calls handle_error
at +237. Its cleanup decrements the lock and can call wake at +289.
Only that wake selects the negative-filter panic path. Field +54
has addend +4 and addresses ENV_LOCK+8. Seven other references
agree at 0x64ffff0.

## Limits

Kind 9 preserves unresolved external slots. No runtime, allocator,
whole-section or unique build claim. No new registration or gate.
Next compare both lock helpers and their panic operands.
