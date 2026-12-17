# RE-012 | Peer admission rejection formatter

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The complete FDE at `0x5aabaf0..0x5aabb18` formats one of three admission
rejections. The old Rust core census candidate for `ParseIntError` has
the same 40 unlinked bytes. The [sysroot review](../RE-002-node115-rust-sysroot-identity/README.md)
rejected its attribution. Merge `ec8efcfac9` restored that candidate and
introduced a conflicting catalogue assertion. The original census remains
available as negative evidence.

The formatter reads the byte at offset zero. Its two PC32 references select
lengths at `0x93c688` and signed displacements relative to `0x93c6a0`.
For tags 0, 1 and 2 the strings start at `0x93ac73`, `0x93ac84` and
`0x93ac9b`. Each string and length agrees with the independent pointer
and length tables used by [both admission paths](../RE-012-node115-connection-limits/README.md).
The final GOTPCREL jump goes through `0x64df720` to the [linked Formatter::pad](../RE-002-node115-std-table-link/README.md)
at `0x167fa70`. Its 1,065-byte digest is checked without additional credit.

[PeerRejectReason](../../../src/node-runtime/src/connections.rs) now implements
Display with padding and precision. The [offline test](../../../src/node-runtime/tests/connection_limits.rs)
covers all three tags, right alignment and truncation. The [verifier](verify.py)
extracts the existing declaration, as_str and Display directly from the Rust
source. It checks each object relocation, both string tables, all three
literals and the pad target. [Raw results](records.json) retain all
differences and seven rejected mutations. The [compiler bytes](rebuilt.hex)
agree at 29 of 40 positions, including all 28 outside the three four-byte
relocation fields. This reclassifies one existing range. Total registered
bytes are unchanged. The original type name, all callers and linked identity
remain open. No gate changed.

## Offline replay

From the repository root on Linux x86-64 with rustc 1.95.0 installed, run

```sh
p=research/work-items/RE-012-node115-peer-reject-display
for n in 1 2; do
    python3 -B "$p/verify.py" "work/peer-reject-display-$n"
done
cmp work/peer-reject-display-{1,2}/peer.o
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=tests python3 -B -m unittest -v test_rust_sysroot_identity_115 \
  test_node115_catalogue.CatalogueTests.test_rustc_195_std_windows_are_relocation_qualified_dependencies
```

[Validation](validation.txt) includes the original conflicting test and the
two source builds. Only the isolated reconstructed test executed. The
captured ELF was read statically.
