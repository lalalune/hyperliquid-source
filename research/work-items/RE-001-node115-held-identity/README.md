# RE-001 held-lock identity lookup

Issue #3906, Foundation, based on main `1be086991fa0c2cfed7c72961074473ba3140f56`. The Linux x86-64 node #115 ELF is 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The original ready-identity reconstruction accepted a supplied vector and counter. The integrated [held module](../../../src/node115-base/src/lock_id/held.rs) now implements the enabled and caller-supplied-key lookups with a real thread-local vector and a shared `RefCell` borrow. The normal locked/offline Cargo build and the standalone comparison build emit identical machine code for both functions under the recorded flags. New Rust type and function names describe the operations. The target's original Rust symbols and the lifetimes of its byte references remain unknown.

| Operation | Full ELF FDE, end exclusive | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: |
| Enabled lookup | `0x154cd10..0x154ce3b` | 258/299 | 257/257 |
| Supplied-key lookup | `0x15d3ff0..0x15d40e4` | 224/244 | 224/224 |
| Generated thread-local key callback | `0x154d330..0x154d383` | 70/83 | 68/68 |
| Core borrow panic | `0x1680ba0..0x1680bcf` | 35/47 | 35/35 |
| Std TLS access panic | `0x5c9d1c0..0x5c9d1ef` | 37/47 | 35/35 |
| Core borrow-error Display | `0x168a550..0x168a565` | 13/21 | 13/13 |

The first two rows compare 543 bytes of project-specific lookup behavior. The next four compare 198 bytes of dependencies. The supplied-key form may be a standard-library specialization containing the project closure. Its two callers, compared fields, borrow Location and entire code extent support the operation attribution. Source-level function boundaries remain unknown.

## What the two callers establish

The enabled lookup accepts its object in RDI and returns a boolean in AL. Only input byte 1 at offset 32 enters TLS. The probe increments a shared borrow count, checks successive 56-byte rows, and restores the count on normal return. It compares a u64 at offset 24, a u32 at 16, length at 8, then byte contents via the versioned `bcmp` import. The remaining 24 bytes of each row are opaque to the comparison. The Rust API uses static byte slices, an explicit record stride, and an opaque 24-byte tail.

The second entry takes a reference to a key in RDI and a query identity in RSI. In FDE `0x150b310`, direct calls at `0x150b4f6` and `0x150b75b` pass the same key slot `0x63fddb8` with different query objects. Its RELATIVE relocation names the 83-byte callback in the table. Each caller tests the enable byte separately. The prior [TLS packet](../RE-001-node115-tls-lock-id) binds the two lazy-mutex callers of the enabled form and the dynamic import. The replay checks those original observations again.

Both the callback and the enabled lookup use the ELF's initial TLS object. The `PT_TLS` memory size is 0x1180 with 16-byte alignment. The relaxed immediates refer to thread-pointer offset -0x1180, so the 40-byte template is at segment offset zero. All 40 initializer bytes equal the Rust template, including the aligned empty vector's pointer value of 8. Both registration paths point to the same destructor and the same registrar. The registrar's libc and fallback branches were previously mapped in [the registration packet](../RE-001-thread-local-dtor-registration-115).

The destroyed-state panic uses the exact Rust sysroot path, line 479, column 25. The borrow panic uses `base/src/lock_id.rs` line 52, column 49. The formatter for the latter passes the 32-byte message to `Formatter::pad` through slot `0x64df720`. An initial hypothesis of `write_str` failed the actual source RELA symbol check. The recorded symbol is `Formatter::pad`.

## File-reference denominator

[references.tsv](references.tsv) rechecks every existing Foundation-inventory candidate for this path using a complete instruction decode from the independent FDE start, a RIP-relative LEA, a file relocation and the source Location. It covers 153 FDEs totaling 350,166 bytes. This is a path-reference denominator. The 151 additional bodies get no first-party lookup credit.

| Lock source lines in decoded order | FDEs | Calls to the TLS registrar per FDE |
| --- | ---: | ---: |
| 52 | 1 | 1 |
| 52 | 1 | 0 |
| 101 | 4 | 1 |
| 115 | 2 | 0 |
| 73, 98, 108 | 5 | 0 |
| 73, 98, 108, 115 | 140 | 2 |

## Reproduce

From the repository root on Linux x86-64, with the pinned Rust 1.95.0 sysroot, GNU ar, Python and Capstone 5.0.7 installed:

```sh
p=research/work-items/RE-001-node115-held-identity
make doctor verify fde-index
python3 "$p/compare.py" work/held-identity
cmp work/held-identity/comparison.json "$p/comparison.json"
cmp work/held-identity/bodies.bin "$p/bodies.bin"
python3 "$p/references.py" > work/held-identity/references.tsv
cmp work/held-identity/references.tsv "$p/references.tsv"
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-base/Cargo.toml
make catalogue-check reproduce
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[comparison.json](comparison.json) records the sysroot archive and member hashes, source symbols, complete masks, raw differences, every bound operand, the captured CIEs and both source and target FDE bytes. The CFA programs agree after accounting for record coordinates and trailing DW_CFA_nop padding. All masks derive from source RELA entries. The three initial-exec to local-exec TLS rewrites additionally require a register-preserving opcode rewrite and the exact thread-pointer offset. Changing the stride from 56 to 48 fails each whole-body comparison. Altering only the masked TLS displacement passes the generic byte mask and fails the independent TLS-object check. The source tests exercise all 256 enable values during a conflicting borrow, each key-field mismatch, a match at the end of the vector, equal bytes at different pointers, empty input, restoration of access and thread isolation.

The previous ready-vector verifier pins the interpreter used on its fixtures. Commit `4309f5dbd` changed that interpreter after its Windows result was retained. A fresh Linux Rust 1.94.1 run reproduced all 23,616 evaluations, seven compiled corruptions and six target-operand controls. Only the compiler host/version string, compiler executable digest and interpreter digest changed. The [original Windows report](../RE-001-ready-identity-rust-115/rust-validation-original-windows.json) and [regenerated Linux report](../RE-001-ready-identity-rust-115/rust-validation.json) retain both provenances.

The eager destructor (33 compiled bytes, 30 native), registrar (217, 255) and access-error formatter (50, 25) differ in full extent. Raw code for both sides is retained. On the destructor's nonempty path the rebuilt code passes alignment 8 and the native body clears EDX before its tail call. The slot resolves to the already catalogued tikv-jemalloc-sys `_rjem_sdallocx` at `0x635de30`. The stock sysroot build above uses the Rust deallocation shim. A separate ThinLTO/Jemalloc experiment produced the native extents for all three; that experiment is outside the six registered comparisons. Loader dispatch for libc, remaining descendants and the ownership of the larger mixed callers remain open. The next question is whether the ThinLTO/Jemalloc build also reproduces the registrar's complete TLS and helper operands. This packet requests no full-component gate.

The first-party Rust is independently authored under the project MIT license. Rust standard-library object excerpts and compiler-generated standard-library code are from rust-lang/rust commit `59807616e1fa2540724bfbac14d7976d7e4a3860`, under [MIT](https://github.com/rust-lang/rust/blob/59807616e1fa2540724bfbac14d7976d7e4a3860/LICENSE-MIT) or [Apache-2.0](https://github.com/rust-lang/rust/blob/59807616e1fa2540724bfbac14d7976d7e4a3860/LICENSE-APACHE). Captured bytes retain their original terms. Only the independently authored tests ran as native code. The node and visor were read statically.
