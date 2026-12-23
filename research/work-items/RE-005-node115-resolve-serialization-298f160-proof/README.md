# RE-005 #3907 · #115 RLP parity and two signature scalars

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed on `166a594cb09de4f23469b7390c0fc3d1cdbfc67e`. Static non-UI work.
The submitted commit identifies the tested change. No captured code ran.

## Coordinator candidate

Register only **0x298f160..0x298f422**, 706 bytes, FDE 0xd73264, 182
instructions, serialization. Placed SHA-256
`d5718c7c8b9fca5b5da9b61642dafbf3ee92fc8f66e7f78f3152079b15d0dc36`.
The four ELF relocation fields start at +0x62, +0x88, +0x173 and +0x266.
The whole body agrees after standard relocation, with zero masks. The 681
bytes at 0x2a00700 and caller A at 0x2986c90 already have foundation rows
node115-i8595-al-2a00700 and node115-i8595-al-2986c90. No duplicate credit.

## Observations and inference

RE-005-node115-part-serialization-28-proof left this root open after
identifying the enclosing list check. RE-005-node115-rlp-flag-pair
established its cursor behavior. Here four disjoint FDEs call the same
entry at 0x2986efd, 0x298737d, 0x29877f5 and 0x2987c3d. Each reads the
byte 64 past its output pointer. Caller A passes the saved cursor, branches
on tag 2 to 0x29870e0 and checks the consumed length on success. The root
itself calls the same scalar at 0x298f1c1 and 0x298f1e7.

The independent MIT Rust specialization in reader.rs decodes parity through
a generic callback instantiated with bool::decode and reads two U256 values
for Signature::new. This identifies an Alloy Signature::decode_rlp_vrs
equivalent for this instantiation. Original source names, crate versions
and enclosing transaction schemas remain inferences. A direct generic
upstream call in an internal wrapper gave 712 bytes. A direct bool decode
with two question marks on scalar reads gave 755. Explicitly matching the
callback result while propagating both scalar errors with ? gave 706.
ruint 1.17.2 gave a 682-byte scalar with shifted arithmetic locations.
1.21.1 gives 681 and the correct source lines. The replay uses the successful
profile only. No assembly, copied instructions, padding or displacement masks.

## Placement evidence

The verifier reads the actual CIE encodings, FDE starts and extents,
checks full disassembly and local branch destinations, and resolves ELF
relocations by symbol plus addend minus place. It reads no displacement
from either compared target body to populate a relocation.

* Dynamic relocations identify memcpy and the two panic slots. Two distinct
  panic FDEs reference the matching add and subtract overflow diagnostics.
* Nine copies of the ruint bytes.rs line 257 and 259 records exist. Disjoint
  references at 0x29fceef and 0x29fd473 bracket one pair at 0x6444128 and
  0x6444140. Source path identity uses the vendored suffix and line/column.
  The registry path and its length differ from the node's vendor path.
* Four .text occurrences share the scalar prefix before its first relocation.
  Placing the full object at each with those bindings selects only 0x2a00700.
* Two copies of the 34-byte bool diagnostic precede LockId. The closer
  formatter by code address (0x29af7e0 versus 0x4f0da40) references the
  following literal at +0x22 in its body. This locality hypothesis selects
  0x602150 independently. The second copy at 0x9199e2 fails comparison.

These are local placement results using the linked ELF layout. No whole-link
reproduction, data equivalence, runtime validation or gate change is claimed.

## Offline replay

Run from repo root with the authenticated ELF and work/index/node-115-fde.tsv.
The lock pins public crates including alloy-primitives 1.5.7, alloy-rlp
0.3.16, bytes 1.11.1 and ruint 1.21.1. Cargo builds dependencies in an
isolated workspace. On an empty cache first stage deps.toml and deps.lock as
Cargo.toml and Cargo.lock under work/resolve-298f160 with an empty src/lib.rs
and run cargo +1.95.0 fetch --locked --manifest-path work/resolve-298f160/Cargo.toml.
The public dependencies retain their upstream licenses.

```sh
p=research/work-items/RE-005-node115-resolve-serialization-298f160-proof
bash "$p/replay.sh" >work/resolve-298f160.log
cmp "$p/offline.log" work/resolve-298f160.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

offline.log records versions, hashes, unplaced hex, exact symbol names and
relocation records. It includes four negative controls on private copies,
one opcode flip per object body, swapped panic destination and wrong
diagnostic copy. Tool versions or local symbol hashes can affect log text.
make doctor and make verify passed at initial checkout 9bb25687dd before
Boat fast-forwards. Packet replay is the change-specific check.
