# RE-002 #3929 · futures-core registration and wake in Linux x86-64 #115

Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Packet only. Base inspected at `bba22bb63cb4b1e39516eee1911ce640fd55de4a`.
No gate or catalogue changes.

## Evidence

Change types: non-ui

Test results: From the repository root on Boat Linux AMD64 with the #115 FDE
index, GNU patch, Python 3.11+, Capstone 5.0.7 and pyelftools 0.32, run

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-futures-core-proof
python3 "$P/verify.py" >work/futures-core-115.log
diff -u "$P/offline.log" work/futures-core-115.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records both unlinked compiler bodies,
the wake slices, raw differences, exception tables and site addresses. The
verifier flips one bit separately in the first CAS, each of three displacement
fields and the exception table of each actual receiver after digest validation.
All ten changes must fail the same comparison. No captured code runs.

Proof of change: The vendor inventory and build provenance give one unversioned
path at file offset 0x4347f2. The ELF's RELATIVE relocation at 0x6410ad8
points at the full path at 0x4347d5, length 86, line 311 column 68. In .text
14 RIP-relative LEAs into RDI have a direct JE predecessor and an adjacent
indirect call through 0x64df830. Its RELATIVE addend 0x1680c10 addresses
the helper loading the 43-byte Option unwrap failure message. These are
specific instruction forms. Other addressing modes and non-panicking users
are outside this count. Each recorded FDE start and range is checked from
the PC-relative .eh_frame record and each body decoded to its end.

### Receiver binding

The independent Arc and Context caller produces the same 215-byte object
body SHA-256 as the Hyper Receiver::load record in
`RE-002-node115-zforks-thinlto-byte-matches` for 0x2e6b7d0.
The other copy at 0x2e99930 already has a peer placement in
`RE-002-i3929-zforks-vendor-peer-relocations`. Both have 203/215 raw bytes
equal. Every other byte belongs to a four-byte relocation with addend -4.
The verifier checks the three target destinations without borrowing a
displacement from the peer or patching the object.

| Offset | Compiler relocation | Target binding |
|---|---|---|
| 189 | PC32 | Location above, same unwrap coordinate, shorter local filename |
| 195 | GOTPCREL | Option unwrap helper above |
| 211 | PLT32 | 0x63f0a50 jumps via 0x64ee178, JUMP_SLOT for _Unwind_Resume |

Both FDE augmentation pointers lead to byte-identical 20-byte compiler LSDA
tables. Only the old waker drop call at +120 has cleanup, landing at +199
to install the replacement before resuming unwind. The normal path registers
before loading the word at Arc allocation +16. Slots +24/+32 hold the waker
pair and +40 the state. The four indirect calls use vtable offsets 16, 0, 24
and 8 in code order. Their concrete runtime implementations remain unknown.

Two further callers at 0x14fc040 and 0x14fc520 contain the same 46-instruction
registration control flow from first CAS through indirect wake. The comparison
retains mnemonics, operand kinds and widths, immediates, memory displacements,
call bases and branch destinations by instruction index including the unwrap
and continuation exits. It ignores other register identities and branch encoding
widths. This supports inlining without identifying either enclosing caller or
proving register dataflow. No byte credit for these slices.

### Source discrimination

The node .comment agrees with rustc 1.95.0 (59807616e). The replay compiles
only the MIT module with probe.rs via rustc +1.95.0 --edition=2018 -O
--crate-type lib --emit=obj, native pointer atomics, no Cargo features.
The checked-in net-utils 0.3.34 file is a comparison input. Applying older.diff
in temporary storage recovers the exact module hash measured after unpacking
[0.3.31](https://static.crates.io/crates/futures-core/futures-core-0.3.31.crate)
with archive SHA-256 `05f29059c0c2090612e8d742178b0580d2dc940c837851ad723096f87af6663e`
from the H2 atomic-waker packet lockfile. Both module hashes are enforced.
The upstream MIT notice accompanies the delta. No fetch is needed for replay.

Both versions emit identical receiver code and LSDA. Registration itself uses
xchg in both. To isolate take/wake from futures-channel and the earlier H2
lockfile changes, the second probe holds the caller fixed and varies only
atomic_waker.rs. Across all 15 digest-checked 398-byte cleanup bodies from
`RE-002-node115-tokio-h2-atomic-waker`, target +96..+146 equals finish
+32..+82 for 0.3.31. The retry and two skip edges are checked. At target
+132..+138 the lock and clearing bit 1 differs in all six bytes from 0.3.34's
xor and xchg. The latter matches 44/50 bytes per loop. No masking.
The placeholder words model spacing only. This does not reconstruct the
complete cleanup or retest the old packet's separate ping handler.

The first receiver is a candidate for stronger binding evidence on an existing
window. Neither receiver is a raw-equal linked FDE. Exact crate release,
private edits elsewhere, Hyper fork identity, original features, memory
orderings indistinguishable on x86, link layout, runtime unwind provider and
full call graph remain open. No new non-overlapping full window is claimed.
