# RE-001 #3929 — What releases the result in the two placement paths?

- Component orderbook, dependency rust-core. Static Linux x86-64 node #115
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference checkout `1835314769`. One previously unattributed S3 FDE.
  The caller offsets and drop dispatch are observations. The Rust type is
  an independent layout hypothesis. No gate requested.

## Reproduce

From the repository root with rustc 1.95.0 (59807616e, LLVM 22.1.2),
Capstone 5.0.7, pyelftools 0.33 and cached locked dependencies, run

```sh
p=research/work-items/RE-001-node115-placement-result-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py" --check work/placement-562d170 >work/placement-562d170.log
diff -u "$p/offline.log" work/placement-562d170.log
python3 tools/byte_window_overlaps.py
```

Use a clean output directory. The original capture and registry operations
used `--record` and `--register` respectively in place of `--check`.
`build.sh` uses the existing RE-001-i3925-vaults-error-drop Cargo.toml and
Cargo.lock offline, then compiles placement.rs twice to objects with one
codegen unit, opt-level 3 and overflow checks. Compare both objects in full
and extract the complete Placement drop symbol. No executable is run.

## Evidence

All addresses are ELF VAs. The complete .text FDE [0x562d170,0x562d195)
has two outgoing tail jumps. The first 16 bytes of the input select the
outer path. Only an all-zero prefix reaches the 16-bit test at +16.
The relevant instructions are

```text
562d170 mov rcx,[rdi]
562d173 lea rax,[rdi+0x10]
562d177 or rcx,[rdi+8]
562d17b jne 562d18d
562d17d cmp word ptr [rax],0x1a2
562d182 jne 562d18d
562d184 add rdi,0x18
562d188 jmp 5625690
562d18d mov rdi,rax
562d190 jmp 5630000
```

In the placement paths identified in RE-006-i3915-spot-modify-twin,
0x558be25 and 0x5591f85 set the result pointer to rsp+0xd0 for calls to
0x5af2180 and 0x5af3990 respectively. Both zero the preceding 16 bytes.
The enclosing functions at 0x558bb80 and 0x5591ce0 also test 0x1a2
at 0x558c09f and 0x55921ff. Cleanup calls from 0x558c495, 0x558c4c9,
0x55925f5 and 0x5592629 pass rsp+0xc0. The checker verifies both caller
FDEs and records site bytes and hashes. This is a bounded caller sample.

## Implementation and comparison

The existing row/map and Error helper windows at 0x5625690 and 0x5630000
anchor the two destinations by target hash. The probe uses the repository's
MIT Error tags and L1Map source. With 418 Error variants the compiler can
encode the Rows case of Result at 418 (0x1a2). An outer u128 discriminant
reproduces the full-width prefix test. A simpler two-variant error model
with a NonZeroU128 field and vector payloads produced a byte comparison
and failed. The exact source enum and opaque row contents remain unknown.

`objects.bin` retains the unmodified symbol. `records.json` records source
and target hashes, relocation fields and frame bytes. Raw equality is
31/37 bytes. All 29 fixed bytes match. Each R_X86_64_PLT32 field at +25
and +33 uses S - 4 - P for its respective helper. All 37 bytes then match.
The source and target have one unchanged CFA rule (rsp+8, return address
at CFA-8), no LSDA and no local data or vtable accesses. Every single-byte
flip, truncation by one and extension by one failed (39/39).

Neither helper is credited here. Rows and Error probe bodies are 212 and
797 bytes against 660 and 842 on target. Their internal calls, data and
unwind closure remain outside this comparison. Next determine which
placement producer paths construct a nonzero prefix.
