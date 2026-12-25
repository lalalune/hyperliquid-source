# RE-012 #3921 | Vault summary selection and parent clone data

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference revision 7f21f18d2f99514a8d8d5c84635931ecb883bada.
Static analysis only. This packet uses the existing independent
src/node115-info-vault-summaries-select crate and its locked workspace.

## Reproduce

From repository root with rustc 1.95.0 (59807616e), GNU nm 2.42 and Python 3.12.3.
The release profile uses ThinLTO, eight codegen units and checked overflow.

```bash
set -e
d=research/work-items/RE-012-node115-vault-summaries-cache-read/selector-clone-data
mkdir -p work/i3921
for i in 1 2; do
  CARGO_TARGET_DIR="$PWD/work/i3921/v$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings" cargo +1.95.0 build --release --offline --locked --bin recon --manifest-path src/node115-info-vault-summaries-select/Cargo.toml
  python3 "$d/replay.py" work/i3921/v$i >work/i3921/r$i
done
cmp work/i3921/r1 work/i3921/r2
cmp work/i3921/r1 "$d/comparison.json"
python3 -m unittest tests.test_info_vault_summaries_select_115
```

## Evidence

- Change types: non-ui
- Test results: Two clean offline builds produced identical comparison.json outputs. All three existing selector tests passed. Both wrong-destination controls rejected.
- Proof of change: RE-007-i3916-info-vault-summaries-select records the iterator's anonymous Location symbol without its contents. Its parent-set clone call at ELF VA 0x294f0b2 leads to the separately catalogued clone_subtree. Linking resolves the anonymous data across codegen units. All nine PC32 references in these two bodies select identical payloads.
- Runtime logs: comparison.json retains complete object, linked and captured text bytes, individual data xrefs and decoded payloads. Reproduction reads the ELFs without executing them.

## Implementation and comparison

The existing reader checks the digest and actual .eh_frame FDE extents.
Iterator 0x294ef80..0x294f19e has 510/542 equal object bytes.
Clone 0x245e760..0x245eb28 has 868/968. Both agree outside
the listed four-byte relocation fields (8 and 25 respectively).
The data comparison follows RIP-relative LEAs in both linked images,
then R_X86_64_RELATIVE pointers for six Locations. It requires the full
path, length, line and column. Three string uses compare 48, 32 and
32 bytes according to the mov esi immediates. Two refer to the same
capacity assertion. Redirecting the height Location to the capacity
Location in the same file or shifting the capacity message by one byte
breaks equality.

## Results and limitations

Observed map.rs lines 306 and 269 and node.rs lines 694, 698, 670 and
240 support a shared Rust B-tree implementation for the cloned parent
relationship. No new window or gate requested. Calls, GOT contents,
unwind tables and whole-program layout remain outside the data comparison.
The Vec collector at 0x235d840 still compiles to 586 bytes against 792.
Next compare the selector's recursive and cleanup calls with their specific
compiled monomorphizations.

## Base checks

make doctor ran and make verify passed at the source revision.
make catalogue-check exited 2 with "Overlapping target windows would double count bytes".
The base data registry includes both node115-sysroot-data-63f3c50 and
node115-vaults-relro-63f3c50 at 0x63f3c50. This packet changes no registry.
