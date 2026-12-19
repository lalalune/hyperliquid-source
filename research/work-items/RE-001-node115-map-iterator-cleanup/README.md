# RE-001 #3929 · Two adjacent Vec iterator destructors

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout ac811f9160. This closes the 401 versus 417 byte
question left by RE-001-node115-archive-iter-drops. Static analysis
only. Foundation allocation, rust-core and rust-alloc dependencies. No gate change.

## 56-byte rows at 0x2824aa0

S3 row 30728 has empty attribution. Its decoded FDE spans ELF VAs
0x2824aa0..0x2824c41, end exclusive, with LSDA at 0x23d920. An
E8/E9 scan of .text with Capstone instruction checks from caller
FDE starts finds three calls. The Peekable drop at 0x1c5c890 adds
56 to RDI before calling at 0x1c5c89e. The registered Vec
specialization at 0x22c2040 calls at 0x22c20f2 and 0x22c218d.
It uses 56 at 0x22c2158 and 0x22c216d.

The iterator takes its current and end pointers from +8 and +24.
Equal pointers bypass row destruction. The stride is 56, and at
0x2824b1d the row word at +24 selects the tree via NEG overflow.
The small representation releases capacity times 96 bytes, skipping
zero capacity. The tree loop calls 0x2442070 until the result word
is zero. At 0x2824bdd the outer buffer release is a tail jump for
nonzero capacity. The exceptional path instead drops remaining
rows at 0x2824c0c through 0x277bc80 and calls the allocator before
resuming unwind.

### Inference and comparison

The MIT probe adapts the map carrier in RE-001-node115-archive-iter-drops.
Taking the BTreeMap iterator drop pointer alongside the tuple and Vec
iterator drops in a three-unit library yields core drop_in_place of
Vec IntoIter with the observed allocator tail jump. Choice represents
the tree/deque shape of the foundation L1Map. The 20-byte outer field,
u64 key and eleven-word value are layout representatives. The stride
and deallocation sizes constrain their combined layout. Their precise
types and owning application state are unknown.

| VA | Role | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: |
| 0x2824aa0 | New iterator window | 389/417 | 389/389 |
| 0x277bc80 | Existing tuple helper | 163/171 | 163/163 |
| 0x2442070 | Existing dying_next | 906/938 | 906/906 |

The two helpers are selected recursively by the actual object symbols.
All three come from one configuration. Only the iterator is registered here, under rust-core.
0x2825bf0 matches under the same mask but calls 0x277cb40 for the
tuple and has a nonempty S3 attribution. It receives no credit here.

[census.json](census.json) contains the untouched object hex, all
differences, complete STT_FUNC and FDE bounds and decoded references.
[bodies.bin](bodies.bin) concatenates positive and negative root sections.
The only masks are four-byte object RELA fields, addend -4. Seven
root PLT32/GOTPCREL fields and ten helper fields are checked including
the two PC32 navigate.rs Locations at 600:48 and 198:39. GOT bindings
use RELATIVE records and the resume stub uses its PLT import.
Root and tree helper LSDA bytes agree, as do CFI programs modulo
trailing zero DW_CFA_nop padding. Controls reject opcode changes,
truncation, each redirected root operand, and changed CFI or LSDA.
An 88-byte small pair retains both the 56-byte outer stride and the
417-byte code size but differs in 39 unmasked bytes.

## 96-byte rows at 0x2824930

The adjacent empty S3 row 30727 spans 0x2824930..0x2824aa0,
LSDA 0x23d8f8. The only direct caller found is the registered
Peekable drop at 0x1c5dbf0. It adds 96 to RDI before calling at
0x1c5dc00. The iterator body advances R14 by 64 to address the map,
then by 96 between rows. At 0x28249db subtracting the capacity
from zero selects the tree by overflow. Its path calls 0x24822a0.
Otherwise 0x24fd330 drops deque elements. Capacity is scaled by
112 at 0x28249f4 and on unwind at 0x2824a3e. Remaining rows go to
0x277dd00 via 0x2824a6c. Structural observations constrain a
nested map, with the particular key and value representatives in
[nested.rs](nested.rs) adapted from the caller layout in
RE-002-node115-rust-core-p02-state-drops/harness/src/bin/peeked.rs.

This root is the alloc Vec IntoIter Drop method, registered under
rust-alloc. It has 332/368 raw equal and 332/332 equal outside
nine RELA fields. A full FDE scan gives one masked match. The
existing tuple helper at 0x277dd00 has 176/196 raw equal and
176/176 equal outside five fields. All targets are checked separately,
including identical compiler references from the root and tuple to the
same two helpers. The tree and deque helpers have extent mismatches
(1190 versus 1871 and 611 versus 262). Their identity remains open.
Root and tuple agree in CFI and LSDA under the rule above. Narrowing
the flat pair to 104 bytes preserves both code length and outer stride.
Only offsets 199 and 273, the two scale factors, differ outside fields.
The same opcode, truncation, redirection and exception controls run
on this root. No helper or masked twin receives new coverage.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and rustc
1.95.0 (59807616e, LLVM 22.1.2). The verifier builds tikv-jemallocator
0.6.0 from the upper-struct-drop-glue offline lock. It compares two
builds per configuration with PIC, opt-level 3, overflow checks and LLVM
import limit 65 for probe.rs. The nested.rs build uses 16 units and
inline threshold 335 with the default import limit. These probe settings do not establish the node's build
flags. No captured program or probe runs.

```sh
p=research/work-items/RE-001-node115-map-iterator-cleanup
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2824930 --stop-address=0x2824c41 artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

See [offline.log](offline.log). Refresh with `--generate`, register with
`--register` using register_census_delta and both dependency shards, then run
`make catalogue`. The 56-byte tuple unwind, personality and CIE linkage, indirect
callers, allocator and panic implementations, data and vtable coverage,
and whole-ELF identity stay open. Next trace the Peekable producer
to distinguish the actual map types from layout equivalents.
