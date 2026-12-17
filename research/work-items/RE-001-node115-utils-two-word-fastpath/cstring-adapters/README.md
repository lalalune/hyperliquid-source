# RE-001 #3929 — startup hard-link allocation and sibling CString calls

Foundation rust-std dependency, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base da42463545680964b97f0e8fb2aac000f5b51e71. ELF VAs, half-open.
MIT probe and checker. Compiler output retains Rust Project Developers
MIT OR Apache-2.0 terms. Cargo.lock pins tikv-jemallocator 0.6.0 and its
dependencies under their own upstream licenses.

## Evidence

Change types: non-ui

Test results: From repository root, Linux x86-64, Python 3.12.3, GNU
binutils 2.42, rustc 1.95.0 (59807616e), cached Cargo dependencies

```sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/cstring-adapters
mkdir -p work
python3 "$q/check.py" > work/cstr.log && cmp work/cstr.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log). Two isolated offline Cargo
release builds with thin LTO, overflow checks and -Csave-temps reproduce
the selected compiler sections and relocations. No probe or target ran.
The probe induces code generation from installed sysroot bitcode.
Only function text is compared. No exception table equivalence assumed.

Proof of change: [startup hard-link linkage](../hard-link-relocations/README.md)
stopped at the allocating adapter (default allocator emitted 157 bytes).
The new build emits all 159 bytes at 0x5c78ed0 including both sdallocx
sites and the unwind call. The caller passes a callback, invoked indirectly
at 0x5c78f12. Reuse the sibling checker's descriptor search and the
registered getenv and lookup_host callback placements. The latter are
address inputs only. The new probe emits a larger lookup_host callback.

The previously exact FileAttr adapter at 0x5c78cd0 gives an independent
RSh relocation and ff15 witness at 0x5c78ce9. Of the two 378-byte
constructor templates this identifies slot 0x64df718 to 0x141e960.
The alternate slot 0x64df6f8 to 0x141e540 fails each comparison. An
initial assumption of identical linked constructor bytes failed. They
share a compiler template only. This agrees with the overload order in
RE-002-node115-openssl-connector-link. Neither constructor receives credit.
All 36 relocations including the witness use zero fields and signed
S + A - P, no masks. Each other placement shifted separately and each
first opcode flipped fails equality for the six proposed rows.

## Controller handoff

Replace node115-thinlto-<start> for these six rows. Each offline.log
line starting with the ID ends with the linked SHA-256 and full hex
slice. Prior counts use RE-002-node115-thinlto-constant-references.

| Start | End | Prior equal | Now equal |
|---|---|---:|---:|
| 5c78aa0 | 5c78b4d | 168 | 173 |
| 5c78b50 | 5c78c08 | 181 | 184 |
| 5c78c10 | 5c78cc8 | 181 | 184 |
| 5c78d90 | 5c78e3f | 170 | 175 |
| 5c78e40 | 5c78ec1 | 126 | 129 |
| 5c78ed0 | 5c78f6f | 156 | 159 |

982 to 1004 equal bytes across 1004 compared. No new coverage,
first-party attribution, runtime behavior or gate claimed. Next test
whether a separate environment writer predicts the getenv lock fields.
