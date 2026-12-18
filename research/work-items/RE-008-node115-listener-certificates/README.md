# RE-008 · #3926 · How does the listener release certificates?

Consensus, Linux x86-64 node #115, ELF virtual addresses, end exclusive.
The sole target is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 452ac0d3a9, with the server Links and listener event packets
of this lane. Static analysis only. No new registration or gate change.

## Evidence

The [event](../RE-008-node115-listener-event/README.md) at
0x2c995f0..0x2c9985e calls 0x2313280 at 0x2c99653. This loop walks
432-byte deliveries. The first 376 bytes contain the header in the model.
The [comparison](compare.py) checks the original call, the following FDEs
and the relocation destinations in [the offline log](offline.log).

| Role in the model | Target FDE | Raw equal | Equal outside RELA | Equal after placement |
|---|---|---:|---:|---:|
| Timeout certificate | 0x230ace0..0x230ade6 | 236/262 | 234/234 | 262/262 |
| Timeout signature map | 0x2303810..0x2303837 | 32/39 | 31/31 | 39/39 |
| QC tree iterator step | 0x2448aa0..0x2448e4a | 906/938 | 906/906 | 938/938 |

The first two addresses already occur in the foundation twin shard. This
probe checks their own call edges using the concrete certificate model.
The last is already in the alloc dependency shard. The previously
registered comparisons retain their original attribution.

At 0x230ace0 a nonempty ring scales its capacity by 96 and calls the
deallocator through 0x64df4a0. The tree path repeatedly calls 0x2448aa0.
At +0x68 in the value, a second map scales ring capacity by 104 or jumps
to 0x247e180 with the tree at +0x70. On unwind from the first map, the
call at 0x230add3 passes the second map to 0x2303810. Both its tree and
ring branches lead to the same destinations as the normal release.
The 104-byte stride agrees with a 20-byte address paired with the
timeout signature in [batch 18](../RE-008-node115-consensus-identity-batch-18/source/messages.rs).
This supports field layout and ownership. It does not establish the
semantics of the values inside the signatures.

## Why the header still differs

At 0x2313280..0x231343b the [probe](probe.rs) gives 443 bytes, 201 raw
equal. There are 212 differences outside the object's eight relocation
fields in a same-offset comparison. The second deallocator operand is
at +0x8b in the object and +0x8e in the node. The log gives the two
offsets for each binding. The following diagnostic never earns credit.

Let H be 2^63. After the timeout certificate release, the node reads
the word at +0xa8. At code offset +0x5a, NEG tests H by overflow, then
a compare checks H+1, then TEST checks zero. The object first checks
H+1, then NEG tests both H and zero. Its carry flag is clear only for
zero. The two instruction sequences therefore partition the word alike.

| First word | Object continuation | Node continuation | Observed use |
|---|---:|---:|---|
| 0 or H+1 | +0x193 | +0x193 | Return |
| H | +0xcd | +0xd0 | Tree cleanup |
| Other | +0x71 | +0x74 | Scale capacity by 96 |

The check pins both sequences and tests seven boundary words, including
the unsigned maximum as a branch control. It makes no validity claim for
arbitrary bit patterns. The three extra bytes in the target disappear in
the alignment before +0x140. Outside the predicate and that NOP, the
checker pairs 95 instructions, checking local branch destinations across
the shift, the moved GOT edge and all other placed bytes. The LSDA agrees.
The first CFI advance over the release path grows from 127 to 130 and the
later one shrinks from 264 to 261. Header identity remains open.

## Reproduce

Use Linux x86-64, Rust and Cargo 1.95.0, Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and the locked Links dependencies available offline.
Run from the repository root.

```sh
p=research/work-items/RE-008-node115-listener-certificates
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" >work/listener-certificates.log
cmp "$p/offline.log" work/listener-certificates.log
```

[build.sh](build.sh) compiles batch 18 messages with two codegen units
and the drivers with one, ThinLTO, opt-level 3 and overflow checks.
The probe uses inline threshold 225. Keeping the timeout tree destructor
available independently changes the Tc body from 213 to 262 bytes.
The probe's QC iterator is 922 bytes. The separate batch 18 channel
driver emits the 938-byte step. Selection requires a relocation from
QC drop glue in the same object. The driver leaves allocator symbols
unresolved at link time. No produced library or captured binary runs.

Two builds must agree on selected unplaced sections, relocation records
and checked frames. For each positive match only four-byte PC32, PLT32
or GOTPCREL operands with addend -4 are excluded. The checker verifies
each target endpoint and applies S + A − P to an object copy. It checks
the RELATIVE slots, unwind PLT import and both navigate.rs locations,
including file bytes and line/column pairs 600/48 and 198/39. The CIE
comparison excludes the personality operand where present. The FDE
checks cover range, augmentation length and CFI modulo trailing zeroes.
LSDA bytes agree where present. All 1,239 one-bit mutations and short
and long controls on each positive body are rejected.

The timeout tree at 0x247e180..0x247e4d1 has 18 non-relocation
differences in this build. All six bindings agree, including the
600/48 panic location shared with the QC iterator. Three pairs of
instructions execute in the opposite order. At offsets +0x43 and
+0x1f4, the object clears eax before copying rbx to rdi. At +0x10e
it clears r13d before eax. The verifier checks that these pairs
account for every remaining difference after placement, with no
credit for instruction reordering.

The optional QC at 0x2311670..0x231172b has 25 differences outside
its two relocation fields. Both bindings agree. All placed bytes
from +0x20 agree. Its first word has the same test-order difference
seen in the header. The CFI of both helpers and the tree LSDA agree.
All six equal-length comparisons together check 33 relocation fields.

Compiler settings and names are hypotheses. Helpers across
the two builds have no combined link proof. Vtables, personality
identity, complete caller coverage and whole-ELF placement remain
open. Can a separate upstream compilation of the optional QC release
change the test order while retaining both inline tree loops?
