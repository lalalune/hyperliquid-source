# RE-001 held-lock snapshots and TLS lifecycle

Foundation issue #3906. Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Reference revision `067512a46b9672712b0370cb5cbd1d2461ade5ac`.

Two 243-byte FDEs copy the current vector of 56-byte held-lock rows. Both call a supplied thread-local key, borrow its cell, allocate space for the row count, copy the rows with `memcpy`, restore the borrow count and return the separate vector in the caller's return buffer. The empty path returns capacity and length zero with the dangling pointer value 8. A count exceeding `isize::MAX / 56` reaches the capacity error before allocation. The linked sources of their borrow diagnostics are distinct Location records for the same `base/src/lock_id.rs:115:74`. Both copies have a cleanup landing pad. The target's original source symbols remain unknown.

The [Cargo implementation](../../../src/node115-base/src/lock_id/snapshot.rs) takes the same kind of key as the [identity lookup](../RE-001-node115-held-identity/README.md). Compiling with ThinLTO and the locked tikv-jemallocator reproduces the native call to `_rjem_malloc` for the copied vector. The [snapshot test](../../../src/node115-base/tests/held_snapshot.rs) checks an empty vector, all three rows and their opaque context words, a conflicting mutable borrow, and independence of the returned vector. Captured code was read statically. Only the authored Rust tests ran.

| Operation | Target FDE (VA) | Raw equal | Equal outside source relocation fields |
| --- | --- | ---: | ---: |
| Snapshot | `0x15d3300..0x15d33f3` | 211/243 | 211/211 |
| Snapshot | `0x476a290..0x476a383` | 211/243 | 211/211 |
| Eager destructor | `0x15b6ca0..0x15b6cbe` | 26/30 | 26/26 |
| TLS access-error Debug formatter | `0x5ca9930..0x5ca9949` | 21/25 | 21/21 |
| Linux destructor registrar | `0x5ca0d20..0x5ca0e1f` | 190/255 | 179/179 |

Four windows totaling 541 bytes enter the dependency register. The fifth is retained here with its true mask. The repository comparator cannot express the registrar's nine unrelaxed R_X86_64_TPOFF32 fields. The reported 179/179 counts the bytes outside all 19 actual RELA fields. The [original comparisons](../RE-001-node115-held-identity/comparison.json) retain the stock sysroot's unequal destructor, formatter and registrar extents.

The destructor sets the key state to destroyed. For a nonempty allocation it passes the row buffer, capacity multiplied by 56, and flags zero to the previously catalogued tikv-jemalloc-sys `_rjem_sdallocx` via slot `0x64df4a0`. The access-error formatter uses the 11 bytes `AccessError`. The registrar's fast route uses the optional dynamic `__cxa_thread_atexit_impl` symbol, with both references and its DSO argument bound. Its fallback uses a 32-byte TLS list with a distinct initial image at thread-pointer offset -0x1150. Each compiler TLS field, including offsets 8, 16 and 24, selects that object. The fatal string, grow helper, key enable, stderr write, drop, abort and unwind destinations are recorded individually. The existing [registration packet](../RE-001-thread-local-dtor-registration-115/README.md) gives the native branch and fallback context. Deeper runtime effects, loader interposition, exception-table action equivalence and a complete Foundation ownership denominator remain open.

Two separately named `LocalKey::with` specializations also emit the 244-byte supplied-key lookup at `0x15d3ff0` with the same bytes as the project's lookup wrapper. This establishes an ambiguity in source ownership. Its registered interval now carries the Rust standard-library dependency attribution. It receives no additional byte credit. The 299-byte enabled lookup remains a first-party window. The two snapshots likewise carry the attribution of their emitted `LocalKey::with` symbols.

## Reproduce

Run from the repository root on Linux x86-64. The existing Stream E1 lockfile supplies tikv-jemallocator 0.6.0 and tikv-jemalloc-sys 0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7. The selected Cargo package builds offline. The authorship and license of Rust and allocator code remain with their original projects. The compiler-generated object excerpts use Rust's [MIT](https://github.com/rust-lang/rust/blob/59807616e1fa2540724bfbac14d7976d7e4a3860/LICENSE-MIT) or [Apache-2.0](https://github.com/rust-lang/rust/blob/59807616e1fa2540724bfbac14d7976d7e4a3860/LICENSE-APACHE) terms. The new Rust and verifier are MIT. The ELF retains its original terms.

```sh
p=research/work-items/RE-001-node115-held-lifecycle
python3 "$p/rebuild.py" work/held-lifecycle-fresh
cmp "$p/comparison.json" work/held-lifecycle-fresh/comparison.json
cmp "$p/bodies.bin" work/held-lifecycle-fresh/bodies.bin
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-base/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[comparison.json](comparison.json) retains the compiler, flags, lockfile and source hashes, raw mismatch offsets, ELF symbol names, source and native CIE/FDE records, explicit TLS values and entire source-symbol extents. The CFI programs match for all five after the addressing and augmentation fields. The source bodies in [bodies.bin](bodies.bin) precede relocation. Changing the row-size multiplier in either snapshot or shifting the registrar's TLS reference eight bytes fails the corresponding check. The next open question is the behavior and origin of the five 1,501-byte key callbacks that visit the same row list.
