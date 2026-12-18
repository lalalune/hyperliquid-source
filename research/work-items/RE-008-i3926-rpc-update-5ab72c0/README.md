# RE-008 #3926 — How is the RPC update channel built?

Consensus, Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new FDE [0x5ab72c0,0x5ab74c5). Source reference 3fa7fb07e4 plus
the [initialization unwind packet](../RE-008-i3926-channel-init-5a442b0).
No gate change.

## Observations

In [0x4faf560,0x4faf9c0), the Location at 0x649fa38 identifies
`node/src/consensus/rpc.rs` 101:37. At 0x4faf71d the caller loads the
address 0x91998a of `rpc update` into RSI. It supplies rsp+0xa0 for
the result, EDX=10 and ECX=5000 before calling 0x5ab72c0 at 0x4faf736.

The callee requests 0x620 bytes, zeros the last 32, then copies a
0x200-byte stack value into a second allocation with alignment flag 7.
The third allocation has three words initialized to 1, 1, 0. Both
later allocations have their first word atomically incremented. The
nine output words at 0x5ab741c..0x5ab743f are the second and third
pointers, label address, length, the fourth argument and a repeat of
the first four words. The three error calls differ in ownership.

| Call | Size | LSDA landing pad | Cleanup before resume |
| --- | ---: | --- | --- |
| 0x5ab745b | 0x620 | none | none here |
| 0x5ab746b | 0x200 | 0x5ab74a7 | 0x5a444e0 on rsp+0x80 |
| 0x5ab747d | 0x18 | 0x5ab7485 | 0x5a3ce10 on rsp+0x80 then 0x5a3c560 on rsp+0x78 |

The pads describe possible unwinding. Runtime reachability on OOM is open.

## Model and comparison

The MIT [probe](server.rs) uses Tokio 1.53.1 unbounded MPSC with
batch 17's Stored layout and allocator. The first allocation fits
32 slots of 48 bytes plus metadata. A shared Arc of a zero-initialized
atomic word and a label accompany both ends. The extra argument goes
only to the sender. Its use, the exact counter type and original source
names remain unknown.

[bodies.bin](bodies.bin) contains the unchanged 517-byte STT_FUNC.
[census.json](census.json) records 475 raw equal and 465/465 equal
outside nine GOTPCREL and four PLT32 fields (width four, addend -4).
[offline.log](offline.log) records symbol roles, target edges, RELATIVE
and memcpy GLOB_DAT checks, frame bytes and controls. Assigning the
observed destinations predicts the entire FDE. Object and static link
both agree outside those fields and match the checked CIE, CFA and
LSDA including six sites. Each byte's low-bit flip fails comparison or
destination checking. Shortening and extending the body by one fail.
Initializing the counter to one leaves a mismatch at offset 338.
Four codegen units preserve the raw code but omit four trailing zero
bytes from the CFA program.

The linked local cleanup calls resolve to distinct symbols. Receiver
0x5a3ce10 also matches, 65/80 raw and 60/60 outside fields with equal
unwind. Its existing dep-rust-core-01 entry names a bounded receiver
of boxed RawValue. Shape alone cannot distinguish types here. The
sender and receiver in this build even have identical unrelocated
bytes. No additional credit. Sender 0x5a3c560 measures 80 versus 171,
receiver helper 0x5aab0d0 measures 604 versus 406 and ArcInner
0x5a444e0 measures 298 versus 205 in this build. Separate comparisons
exist for these helpers. Joint code generation, allocator and other
external implementations, whole-ELF placement and component identity
remain open.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33. Run from repository root. [build.sh](build.sh) uses
locked offline dependencies and allows unresolved allocator symbols in
the inspection link. Compiler settings are experimental. Static only.

```sh
set -eu
p=research/work-items/RE-008-i3926-rpc-update-5ab72c0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/rpc-update-5ab72c0-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
objdump -d -Mintel --start-address=0x4faf71d --stop-address=0x4faf73b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5ab72c0 --stop-address=0x5ab74c5 artifacts/node/115/hl-node
```
