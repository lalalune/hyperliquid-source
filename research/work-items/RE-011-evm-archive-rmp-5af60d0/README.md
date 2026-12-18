# RE-011 #3918 | BlockAndReceipts MessagePack writer at 0x5af60d0

Component evm, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 669267a1a0. How does the archive block pass read_precompile_calls
to the MessagePack writer? Static comparison only. No gate request.

## Evidence

All ranges are ELF virtual addresses with exclusive ends. Calls at
0x5828c54 and 0x5828d26 inside 0x5828a30..0x5828f7b reach the whole
0x5af60d0..0x5af62e5 FDE. census.py decodes these and the two calls
in the map path from the start of the containing FDE. Indirect
callers remain open.

The writer tests the byte at writer+11 to choose map or array length
5. It writes each key only in map mode. A key result other than 2
takes the error path before the corresponding field. The first four
nested values must return 0x8000000000000004 in the first result word
to advance. The last field selects an address or an explicit nil.

| Key | Key VA | Value target |
|---|---|---|
| block | 0x93ea3b | 0x5af7a60 |
| receipts | 0x459188 | 0x52d95a0 |
| system_txs | 0x93ea40 | 0x527d2d0 |
| read_precompile_calls | 0x93ea4a | 0x4daa4e0 |
| highest_precompile_address | 0x93ea5f | 0x4e2e850 or 0x52f0080 |

At 0x5af6233 RSI takes the input address plus 0x3a8. RDX receives
the writer. The direct call at 0x5af6242 reaches 0x4daa4e0..0x4daa5bb.
That function branches on the first word's minimum signed value and
uses stride 56 on the deque path at 0x4daa553. It calls 0x527d660
at 0x4daa5ad. The nested L1Map model fits this stride with an address
and a 32-byte map. This agrees with the archive field declaration in
RE-008-alt-state-type-decoders/harness/evm/l/src/node.rs. The 219-byte
map serializer matches outside its single PLT32 operand. The existing
registration as a copy of 0x2d57470 earns no new credit. The inner
collector differs, so the exact types are still inferred.

## Implementation and comparison

The MIT evm.patch replaces the tagged BTreeMap stand-in of
RE-011-node115-evm-block-writers with the deque/tree iterator adapted
from RE-014-i3924-template-instance-slice-eq/crate/src/l1_map.rs.
It specializes the existing derived record on a nested map. With
the serializer outlined in the library profile the candidate had a
six-byte indirect call and measured 534 bytes. Inlining the old
collector reached 533 with unequal register operands at +357 and
+369. Compiling the patched exercise as the binary crate makes the
outlined call direct with the field in RSI. The build retains the
original auxiliary instantiations and the layout-only wire conversions.

Two clean Rust 1.95.0 builds agree. One new relocation-qualified window,
zero fully raw-equal functions. 464/533 bytes agree raw and 461/461
outside five PC32 and thirteen PLT32 operands of width four and addend
-4. bodies.bin is the unmodified post-ThinLTO STT_FUNC. census.json
includes native hex, raw differences, per-field symbol and destination,
helper lengths and hashes. The mapping between object symbols and target
VAs is bijective. The five keys agree including receipts at section
offset 8. FDE extent and CFI agree excluding CIE and initial PC
placement. No LSDA. No GOT or vtable operand in this writer.

## Reproduce

Linux x86-64 from repository root, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, locked dependencies cached. build.sh uses the existing
block-writers Cargo.lock and RUSTFLAGS path remap. Release ThinLTO,
opt-level 3, overflow checks, v0 mangling, ten local codegen units.
Only objects are emitted for the probe. Neither the node nor the
harness is executed.

```sh
D=research/work-items/RE-011-evm-archive-rmp-5af60d0
W=$(mktemp -d work/evm-archive.XXXXXX)
for i in one two; do
  bash "$D/build.sh" "$W/$i"
  python3 -B "$D/census.py" "$W/$i"
done
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

For regeneration use census.py with --write then python3 -B
"$D/register.py" and make catalogue. offline.log retains the rejected
32 target mutations per build, truncation, extension, shift, opcode
and each relocation omission. Renaming read_precompile_calls to
read_precompile_callx preserves the entire candidate body and fails
literal validation at 0x93ea4a.

## Results and limitations

Besides the map wrapper, FixedBytes and serialize_none match modulo
their own relocations. Seven helper comparisons have unequal lengths
(candidate/target). Map and array length each give 713/735, write_str
1270/1201, block 604/253, receipts 858/844, system transactions
924/908, and the map collector 1180/2799. Earlier matches of individual
callees do not close this build. Recursive operand bindings, CIEs,
final placement and the EVM denominator remain open. Next compare
the iteration and buffering paths of 0x527d660.
