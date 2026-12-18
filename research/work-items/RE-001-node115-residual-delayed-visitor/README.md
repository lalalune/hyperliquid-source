# RE-001 #3929 | Which sequence does 0x38a35f0 read?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 70754c8629. One empty-attribution FDE from the S3 ledger.
The compared function belongs to vendored serde_core 1.0.229, allocated
to foundation. The action-wire layout supplies a type parameter.

## Reproduce

Run from the checkout root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.

```sh
p=research/work-items/RE-001-node115-residual-delayed-visitor
(cd "$p" && sha256sum -c MANIFEST.sha256)
root=$(mktemp -d work/delayed.XXXXXXXX)
bash "$p/build.sh" "$root"
python3 "$p/check.py" "$root"
objdump -d -Mintel --start-address=0x38a35f0 --stop-address=0x38a387f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3bef1e0 --stop-address=0x3bef25d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c4ce80 --stop-address=0x3c4ce99 artifacts/node/115/hl-node
```

The build copies the RE-008-alt-state-type-decoders state harness and its
locked dependency graph to work/. It appends layout.rs, selects two Vec
readers, builds offline with four jobs and runs two ThinLTO links with
checked overflow, opt-level 3 and 16 codegen units. The jem_abi allocator
and probe main are shared with RE-001-node115-residual-perp-visitor.
Neither the probes nor the captured executable run. The optional
check.py --register flag writes the measurements through the registry
writer to dep-vendored-crates-06.json.

## Observations

Addresses are ELF VAs and ends are exclusive. The rmp-serde caller
0x320c660..0x320cdce calls 0x38a35f0 at 0x320cb12. The full visitor
ends at 0x38a387f (start file offset 0x38a25f0). At 0x38a3616 the
allocation bound is 0xc7c, the integer quotient of 1 MiB by 328.
0x38a3635 multiplies the capacity by 0x148. The loop loads a byte,
calls 0x3bef1e0 at 0x38a36e0 and checks for tag 2 at 0x38a36ed.
The count overflow path references 0x6473f88. Its relocated path
ends in serde_core/src/de/value.rs at 1096:17, the increment in
SeqDeserializer. The source and target build prefixes differ.

The decoder's LEA at 0x3bef204 takes the address of 0x6475638.
The relative relocation at +24 names 0x3c4ce80. That formatter
references the exact 20 bytes `struct DelayedAction` at 0x7b9c4b.
The object vtable, method and literal are followed independently
from the visitor relocation. The decoder uses the invalid-type
format at 0x44f07a and stores 2 in the first word. The copied-byte
path can reject individual bytes even though it contains the general
collection code. The sequence path at 0x320c817 calls 0x38a75c0,
outside this packet's allocation.

## Inference and controls

The six fields follow the independent RE-002-node115-serde-family-b
model and the offsets in RE-001-foundation-link-json. ActionLayout is
a reduced enum for the 240-byte owned payload. It cannot decode the
full action set. The visitor adds 16 to the row pointer at 0x38a37a4,
then calls 0x3d8e910 on the normal and unwind cleanup paths. The
compiler produces this offset when ActionLayout has a separate drop
function. Reproduce the failed single-root probe with

```sh
neg=$(mktemp -d work/delayed-control.XXXXXXXX)
sed 's/ use_it::<Vec<ActionLayout>>(b);//' "$p/build.sh" >"$neg/build.sh"
bash "$neg/build.sh" "$neg"
python3 "$p/check.py" "$neg"
```

That check must fail. The single-root object calls drop on the whole
row, with 573/583 unmasked bytes equal. The different offsets are
436, 437, 439 through 445, and 530. The two-root object passes.
This is a probe configuration. The original compilation units are
unknown. The checker also rejects truncation and a separate one-bit
mutation at every offset, including each relocated byte.

## Results and limits

bodies.bin holds the unmodified 655-byte STT_FUNC. comparison.json
records hashes, raw differences, call site, both helper bodies, FDE,
CFI, LSDA, slots and symbol names. Both builds agree. The visitor
matches 588/655 bytes raw and 583/583 outside 18 four-byte PC32,
PLT32 or GOTPCREL operands with addend -4. Each target displacement
is checked. The memcpy and unwind imports are resolved. All 76 LSDA
bytes at 0x2ce968 and CFI bytes agree, excluding the CIE pointer and
linked code and LSDA references. One relocation-qualified window,
zero raw-equal bodies. No gate changes.

For corroboration the already registered decoder at 0x3bef1e0 matches
106/125 raw and 105/105 unmasked. The formatter at 0x3c4ce80 matches
21/25 raw and 21/21 unmasked. Neither is counted again. Full action
semantics, the remaining drop and growth helpers, transitive calls,
data, personality and whole-ELF placement remain open. Next compare
the variants reached by the jump table in 0x3d8e910 to the owned
action payloads.
