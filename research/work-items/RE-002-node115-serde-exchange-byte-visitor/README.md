# RE-002 · Typed Exchange byte visitors through the last default block

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
`artifacts/node/115/hl-node`. Addresses are ELF VAs, ends exclusive.

## Question

Can the typed state decoder account for both entire 15,510-byte callers of
the [59 ordered sequence readers](../RE-002-node115-serde-exchange-sequence-children/)?
The prior direct visitor was 15,430 bytes. At both callers the initialized
PriorityTracker path reads random keys at TLS offset −0x450. The conditional
initialization and increment disagree with the earlier out-of-line
LocalKey call. On the HIP-3 path the compiler had also grouped an optional
half-life payload and a slippage double into one 16-byte move. The target
moves the former in a general register and the latter via XMM.

[build.sh](build.sh) selects PIE and [hypothesis.py](hypothesis.py)
changes the priority constructor from forced inlining to an ordinary inline
hint on a private copy of the existing decoder. With the original
duration representation this gives 15,462 bytes. In the second build
the optional field still uses the existing Duration deserializer, with
its validation. It keeps the accepted float's bits via f64::to_bits.
This preserves their value for comparison without assuming the node reads
an unsigned integer on the wire. It is a storage hypothesis. Both builds
use the full existing HyperEvm decoder and the earlier sequence harness.

## Results

| Entire target FDE | Unplaced raw equal | Outside linker fields | Exact child call offsets |
|---|---:|---:|---:|
| 0x185f330..0x1862fc6 | 14,456/15,510 | 14,335/14,359 | 59/59 |
| 0x2fe66b0..0x2fea346 | 14,450/15,510 | 14,335/14,359 | 59/59 |

[records.json](records.json) records the unplaced [body](bodies.bin),
all differences, and the 287 four-byte fields. There are 161 PLT32,
93 PC32, 32 GOTPCREL and one GOTTPOFF. At field +11474 the comparator
also checks the three-byte register-preserving IE to LE relaxation
and the literal TLS displacement. Relative CFI agrees up to trailing
padding, as do both 696-byte exception tables and the CIE outside
the personality reference. All 118 callee instances reuse identical
child object hashes and relocations. Their 90 distinct FDEs remain the
prior packet's comparisons and have no added credit here.

The complete nonfield difference in each body spans +0x2b61..+0x2b79.
The compiled order is mode, maximum depositors, maximum slippage.
The native order is maximum slippage, maximum depositors, mode.
Both issue these independent writes.

| Stack destination | Width | Value | Evidence |
|---|---:|---:|---|
| rsp+9 | 1 | 2 | immediate byte store |
| rsp+0x30 | 8 | 1,000 | zero-extending eax write and rax store |
| rsp+0x28 | 8 | +0.0 | xorps zero and movsd store |

[rebuild.py](rebuild.py) checks the complete instruction groups in
each block and rejects two changed-byte controls. This separate
observation does not mask or permute any bytes for comparison.
Both raw and relocation-qualified equivalence remain false. Actual
type names, build policy, placement, transitive code, other data and
whole-image equality are open. No registration is requested.

## Offline replay

Use Rust 1.95.0, GNU c++filt, Python 3 and Capstone 5.0.7 with the
pinned state, EVM and prior packet files. There are no executions of
captured artifacts. Two independent roots produced identical
[output](offline.log) and [records](records.json).

```sh
p=research/work-items/RE-002-node115-serde-exchange-byte-visitor
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/visitor-a
python3 -B "$p/rebuild.py" work/visitor-a
bash "$p/build.sh" work/visitor-b
python3 -B "$p/rebuild.py" work/visitor-b
```
