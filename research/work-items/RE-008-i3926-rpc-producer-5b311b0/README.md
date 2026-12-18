# RE-008 #3926 · Selecting the boxed RPC queue at 0x5b311b0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only. This extends the [queue cleanup](../RE-008-i3926-rpc-queue-5a44eb0/)
to the producer and the caller's actual limit. No captured program or
probe ran. The only added window is the full .text FDE
[0x5b311b0,0x5b315ae).

## Observed selection and ownership

In [0x5a79730,0x5a7b155) the source locations at 0x5a799eb and
0x5a7ac45 identify node/src/consensus/rpc.rs and server.rs. A call at
0x5a7a262 passes the iterator at rsp+0x80. The stores at 0x5a7a236,
0x5a7a23e, 0x5a7a24a and 0x5a7a252 pass the same pointer twice
at +0x20 and +0x30, a limit of **two** at +0x28 and another pointer
at +0x38. See [offline.log](offline.log) for decoded operands and xrefs.

* At 0x5b311e5 a zero count goes to the empty vector path. Otherwise
  0x5b311ee decrements once before the scan. The cursor and end at
  +8 and +0x18 bound a sequence of 20-byte records. The two comparisons
  starting at 0x5b31206 and 0x5b31369 load 16 and 4 bytes from the
  filter context at +0x20 and +0x30. An equal record advances the
  cursor by 20 and repeats the scan without consuming another count.
  0x5b31276 and 0x5b313b0 handle unequal records.
* The first selected record goes at +0x29d0 of the temporary at
  rsp+0x68. Its first word comes from iterator +0x30. The next 40 bytes
  come from the pointer at +0x38. The store at 0x5b312d3 clears
  byte +0x29f8. The allocation and copy request 0x2a00 bytes.
  0x5b31305 requests 32 bytes for four pointers, initially storing
  one. Later iterations can grow the output via 0x5963a10. The
  observed limit of two cannot exhaust those four slots.
* Empty input and all-equal input converge at 0x5b3123a, returning
  capacity zero, pointer 8, length zero. Input deallocation uses
  capacity times 20. Failure paths drop the temporary via 0x5b0aa00,
  an allocated box via 0x5b133d0 or the partial vector via 0x5b15ac0.

## Compiled interpretation

[produce.rs](produce.rs) models a consuming iterator with filter,
take, map to boxed RPC futures and collection. The order means that
an excluded record followed by two different eligible records still
produces two boxes. There is no deduplication among eligible records.
The 20-byte values are consistent with addresses. The exact identity
of the excluded address remains open. The probe adapts the earlier
[timeout layout](../RE-008-i3926-rpc-timeout-5b0aa00/) to hold the
observed captures and preserve the address across suspension. Opaque
storage and a non-polling Call model destruction only.

| VA | Role | Bytes | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x5b311b0 | SpecFromIterNested | 1022 | 942 | 922 |
| 0x5b15ac0 | Partial vector | 236 | 210 | 204 |
| 0x5b133d0 | Box | 62 | 49 | 46 |
| 0x5b0aa00 | Timeout | 257 | 221 | 209 |

The last three rows are existing placements verified through linked
edges, with no new credit. [census.py](census.py) checks the 25
four-byte PLT32 and GOTPCREL fields of the producer, target destinations,
relative slots, memcpy import and direct linked symbols. Placing the
operands at the observed destinations reproduces the full body.
Object and linked frame checks include all 11 producer LSDA sites.
The checker flips one bit at each position, checking changed destinations
inside the mask, and rejects one-byte shorter and longer bodies.
No padding is masked.

## Joint comparison

The second build in each replay replaces Call with the
[net-utils request](../RE-008-i3926-rpc-call-5b279e0/request.rs).
It keeps the producer's address, context and payload captures and
outlines optional stream destruction. It gives identical producer
object bytes. The same linked chain now reproduces all four rows
above, 0x5b279e0 and its connect, write, read, Client and optional
stream drops at 0x5b28d00, 0x5b270c0, 0x5b26c40, 0x5b20230 and
0x5b26b00. Each direct call resolves to the tested helper symbol
at the linked address. These are supporting comparisons only.
The optional timer reached at 0x5b245b0 is 136 bytes in the target
and 210 bytes in this ThinLTO build. The separate timeout proof
covers that timer under different compilation settings. A single
placement including it remains open.

## Controls and gaps

Moving take ahead of filter produces 1193 bytes. Moving the compared
field back eight bytes preserves length and relocation offsets but
misses at offsets 90, 95, 445 and 450. Using local LTO alone produces
1048 bytes. The untested concrete application types, payload semantics,
poll logic, transitive helpers including reserve, full allocator and
slot implementations, vtables and whole-ELF placement remain open.
The toolchain settings describe a reproducible candidate. No identity
gate changed.

## Reproduce

Linux x86-64, Rust 1.95.0, Python 3.12.3, pyelftools 0.33 and
Capstone 5.0.7. The [build](build.sh) uses locked offline net-utils
dependencies, the batch 18 allocator adapter and ThinLTO with four
codegen units. Static linking tolerates unresolved allocator imports.
Initial capture added --record to the same checker.

```sh
set -eu
p=research/work-items/RE-008-i3926-rpc-producer-5b311b0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in 1 2; do
    d=work/rpc-producer-5b311b0-$i
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/result.log"
    cmp "$p/offline.log" "$d/result.log"
    sha256sum "$d"/{probe,chain}/main.main.*.0.rcgu.o "$d/result.log"
done
objdump -d -Mintel --start-address=0x5b311b0 --stop-address=0x5b315ae artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a7a216 --stop-address=0x5a7a267 artifacts/node/115/hl-node
```

Both clean runs produced object
529b5ae12fe6aeb218ce57d3399a859b3a316b9c3e0d582fdeb3407f9d8abe2f
and chain object
5be2180a66a69bf7dca6d906bba45c5e87ee2c4144dea9aa996edf1f770fcdd0
with log 0fcb878886c641f7544684ec4df1afd13601b80cac45501e03a7b813df40abbc.
