# RE-008 #3926 · Which resources survive a suspended RPC worker?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 12309aa160. Static partial identity evidence. All addresses below
are ELF VAs with exclusive ends.

## Observations

The [constructor and poll study](../RE-001-node115-rpc-store-update-dispatch/README.md)
left the destructor uncompared. At 0x4faf833 the constructor takes the
address of the descriptor at 0x649fa68 for "consensus rpc store". The
RELATIVE entries bind its destructor to 0x4f35760 and poll to 0x4faf9c0.
The middle words are 136 and 8. The constructor also calls 0x4f35760
at 0x4faf932 on the stack value during cleanup. Poll uses the Location
node/src/consensus/rpc.rs 108:60 and reads the state byte at +128.

The destructor runs cleanup for states 0 and 3. States 1 and 2 skip
it. In each live state the receiver goes first at offset zero. Then
two strong counts at pointers +32 and +40 are decremented, followed by
a third at +48. The slow paths use three different GOT slots. A throw
from receiver cleanup invokes the store pair destructor at 0x4f35852
or 0x4f35877 before releasing the last reference. The same store slow
paths occur inside that pair destructor and in the constructor cleanup.

## Reconstruction and controls

[rpc.rs](rpc.rs) models the worker as an async move loop with two nested
receive futures. Its gate occupies 24 bytes. The first f64 and next
zero word follow the constructor at 0x4faf7b4. The rest is opaque.
The [upstream witnesses](up.rs) keep five shared Arc specializations
separate. Their payloads, the names, update fields and timer type are
inferences. The extra teardown user keeps receiver and store drop
glue available. Queue close, poll and update processing are external
Rust boundaries. The probe is compiled to objects only.

| Complete FDE | Raw equal | Outside RELA | Placed |
|---|---:|---:|---:|
| Worker 0x4f35760..0x4f358a1 | 253/321 | 253/253 | 321/321 |
| Receiver 0x4f354e0..0x4f35569 | 106/137 | 105/105 | 137/137 |
| Stores 0x4f33710..0x4f33777 | 83/103 | 83/83 | 103/103 |

Three relocation-qualified bodies, zero raw-equal. Only the first
adds coverage. The second and third already occur in
[batch 17](../RE-008-node115-consensus-identity-batch-17/README.md)
and [wave 20](../RE-002-node115-hashbrown-wave20-glue-link/README.md).
[census.py](census.py) compares the compiler's 32-byte vtable including
both pointer relocation roles, then compares complete STT_FUNC bodies
with the target FDEs. Only four-byte PLT32 and GOTPCREL fields with
addend -4 are normalized. Each destination is checked and S + A - P
must reproduce every byte. It checks CIE except personality displacement,
range, augmentation length, CFI except zero padding, and LSDA bytes.
Record linkage and relocated frame and LSDA pointers are excluded.
The two builds agree. All 561 low-bit mutations and all truncation and
extension controls fail. Shrinking the gate to 16 bytes moves the state
to +120, produces a 128-byte future and shortens drop to 318 bytes.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools,
GNU binutils and rustc 1.95.0. [build.sh](build.sh) compiles the
upstream rlib at O0 and the worker at O2 with checked overflow and
one codegen unit. No external Rust dependencies or captured execution.

```sh
d=research/work-items/RE-008-node115-rpc-worker-drop
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/rpc-worker.log
cmp "$d/offline.log" work/rpc-worker.log
objdump -d -Mintel --start-address=0x4f35760 --stop-address=0x4f358a1 artifacts/node/115/hl-node
```

[Offline log](offline.log), [records](census.json) and [unmodified
object bodies](bodies.bin) preserve the results. The poll candidate
is 771 against 1537 bytes. Its vtable role alone is established.
The constructor, 0x5aab0d0 close, Arc slow paths, personality, panic
and resume implementations, linked layout and component identity
remain open here. Next compare the two wrapped store cleanup paths
at 0x4f30d40 and 0x4f31640. No gate change.
