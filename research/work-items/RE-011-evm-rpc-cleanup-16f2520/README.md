# RE-011 #3918 | Closing the local cleanup calls from 0x16ef450

HyperEVM system transaction projection, shared Alloy and rust-core
dependencies. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline RE-011-evm-rpc-transaction-16ef450, roots.rs and the
two build inputs pinned by that packet. No new windows or gate request.

## Evidence

The [constructor comparison](../RE-011-evm-rpc-transaction-16ef450/README.md)
identified a 985-byte destructor where the node uses 989 bytes. Its
caller is reached at 0x232e5e3 in the system transaction projection.
All addresses are ELF VAs with exclusive ends. The new build preserves
the caller's 468 bytes exactly as compiled, including all zero
displacements. Its PLT32 field at offset 450 binds the cleanup call at
0x16ef611 to a local Recovered<TxEnvelope> destructor in the same object.
Following this actual symbol avoids selecting a matching but unrelated
inner enum destructor. The role names are inferred from compiler symbols.

| Full #115 FDE | Inferred role | Raw equal | Outside fields | Four-byte fields |
| --- | --- | ---: | ---: | ---: |
| 0x16f2520..0x16f28fd | Recovered envelope | 855/989 | 845/845 | 36 |
| 0x16f41f0..0x16f42a2 | TxEip4844 | 166/178 | 166/166 | 3 |
| 0x16f4700..0x16f475d | BlobTransactionSidecarVariant | 81/93 | 81/81 | 3 |

The second and third functions are the four direct local call edges
at 0x16f262a, 0x16f2780, 0x16f2788 and 0x16f27ca, respectively in
pairs. All three functions already have registry entries. Zero new
bytes counted. This independently binds the call chain in one build.

Each text mask is an object PC32, PLT32 or GOTPCREL with addend -4.
records.json keeps the unplaced and target text, relocation symbols,
targets and all raw frame pairs. The only data mismatch is the zero
jump table before placement. Its four PC32 entries resolve to the
observed labels from 0x47d46c. The repeated panic string and Location
bytes agree, including the path through 0x640bb70 to 0x442e47.
Capstone independently identifies the six long local jumps, which
remain unmasked, and all 42 fields. The allocator, panic functions and unwind
runtime are call boundaries.

### Buffer dispatch

The four calls at 0x16f2568, 0x16f2603, 0x16f26b0 and 0x16f2769
and the tail jump at 0x16f42a0 use method offset 32. Relative to
the start of the buffer, all pass the address at +24, pointer at +8
and length at +16, in rdi, rsi and rdx. The envelope paths place the
buffer at +32 or +48 and the TxEip4844 path uses +32. The fifth
method agrees with Bytes drop for five compiled table forms.
[Existing linked methods](../RE-002-node115-bytes-block-link/README.md)
supply the independent method images. The checker verifies every slot
against the ELF relative relocations and every corresponding body.

| Table | Buffer | Drop |
| --- | --- | --- |
| 0x6403fc0 | static | 0x161bce0 |
| 0x6404008 | shared | 0x161bc50 |
| 0x64040c0 | promotable odd | 0x161c3f0 |
| 0x64040e8 | promotable even | 0x161c4c0 |
| 0x6404170 | shared BytesMut | 0x161cf00 |

Scanning .rela.dyn for adjacent static_to_vec and static_to_mut
entries gives 56 static tables including 0x6403fc0. For every one,
the 30-byte static_clone matches after placing its sole PC32 at
offset 22 against that table. The four remaining method bodies match
directly. Shifting the table by eight bytes or swapping is_unique
and drop fails for each. tables.log lists the five reference tables
then all 56 static cases in VA order. This establishes compatible
destinations, leaving runtime selection, custom owners and other
possible table forms open. No twin adds coverage.

Unwind comparison includes CIE and FDE programs and the LSDA. The
envelope object's FDE is 68 bytes versus 64 in #115. After the length,
CIE link, start PC and LSDA reference, the sole difference is four
extra terminal DW_CFA_nop bytes in the object. The other two FDEs
have equal programs with no LSDA. No linked identity claim.

## Implementation and comparison

The same MIT probe uses alloy-rpc-types-eth and alloy-consensus 2.1.1
(MIT OR Apache-2.0). Cargo's offline precise update changes only bytes
from 1.12.2 to 1.11.1 and its checksum. The resulting lock SHA-256
is 34766972357928de847af04ac121cf7baa7d85582cd969f9a7a851394ee55e55.
The primary build uses 16 final codegen units. With 1.12.2 and 16
units or 1.11.1 and one unit, the caller still agrees but the cleanup
shrinks to 985 bytes. This distinguishes build configurations without
proving the original lock or flags.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12, Capstone 5.0.7
and pyelftools 0.33. Run at the repository root. The two fetches
are only for cold caches. No node or probe is executed.

```sh
D=research/work-items/RE-011-evm-rpc-cleanup-16f2520
for M in RE-011-i3924-eth-rpc-json-writers/crate RE-011-i3922-jsonrpsee-server-glue/harness; do
    cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/$M/Cargo.toml
done
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/compare.py" >work/cleanup.log
cmp "$D/offline.log" work/cleanup.log
python3 -B "$D/links.py" >work/cleanup-tables.log
cmp "$D/tables.log" work/cleanup-tables.log
```

Two separate target directories reproduce the primary bodies.
The first shares dependency builds with the controls. Replay allows
one-to-one symbol renaming and object CIE placement changes.
offline.log retains extent, opcode and relocation controls. Next
trace the buffer producers upstream of 0x232e5e3.
