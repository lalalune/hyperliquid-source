# RE-011 #3922 · Request store snapshot

Component `evm-rpc`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT probe, based on the [request IP lookup](../RE-011-i3922-request-ip/)
and [fee range cancellation](../RE-011-i3922-fee-range-drop/) probes.
The question was whether replacing the IP lookup's opaque 120-byte store
with three 40-byte readers would reproduce both its snapshot and cleanup.

## Result

The same Rust build reproduces five complete FDEs. The snapshot is already
registered by [storage](../RE-009-node115-archive-index-clone/). This comparison
binds it to the IP lookup and the three-reader cleanup in one compilation,
including the swapped-reader control. It adds no window or byte credit.
The original build log labels the snapshot `new` relative to the four
earlier RPC witnesses, before the cross-component overlap check.
The bounds are ELF virtual addresses with exclusive ends. Raw equality is
measured before filling any relocation. Candidate counts use every #115 FDE
of the same size and exactly the fields emitted by the compiler.

| FDE | Role | Raw equal | Equal outside RELA | Candidates | Unwind |
| --- | --- | ---: | ---: | ---: | --- |
| `0x232ae70..0x232b06b` | Store snapshot | 455/507 | 455/455 | 1/51 | Equal |
| `0x2a06530..0x2a06707` | IP lookup | 443/471 | 443/443 | 1/91 | FDE padding |
| `0x29e4c10..0x29e4cce` | Store drop | 152/190 | 150/150 | 5/114 | Equal |
| `0x22fc9b0..0x22fc9e2` | Partial snapshot cleanup | 42/50 | 42/42 | 8/127 | Equal |
| `0x29f5570..0x29f55a2` | Store drop cleanup | 42/50 | 42/42 | 8/127 | Equal |

The IP lookup calls `0x232ae70` at `0x2a0654c` before testing the
extensions. All 13 prior caller edges are checked. Each reader begins at
`+0`, `+40` or `+80`. For each, the snapshot loads a byte count at
reader offset 16. A nonempty prefix gets its own allocation and a copy
from the pointer at offset 8. A zero count takes the pointer-1 branch.
Both paths increment the referenced counter via the pointer at offset 24,
trap at `0x232b041` on a nonpositive signed result, then copy the
byte at offset 32. The output capacity equals the copied length.

The first two readers are saved on the stack. The exceptional edges for
the second and third allocation failures land at `0x232b052` and
`0x232b043`. The latter drops the second reader, then joins the first
reader cleanup. Both direct calls reach `0x22fc9b0`. The store drop
reaches a separate copy at `0x29f5570`. Independent local drop symbols
in the two Rust codegen units explain those two bindings. Ignoring
relocations alone cannot distinguish the eight candidate bodies.

## Evidence and reproduction

The [Rust witness](store.rs) implements the three-reader Store. The
[rebuild](rebuild.py) keeps the existing extension lookup and error layout,
substituting this store and a new entry point. It checks the IP type's
16-byte SIMD constant, resolved allocator and cleanup GOT entries,
`memcpy` in `.rela.dyn` and `_Unwind_Resume` through the PLT. Every
snapshot field is a four-byte PLT32 or GOTPCREL reference with addend
−4. The replay places each field on a separate copy using its symbol
binding and checks every resulting byte. The [object bodies](bodies.bin)
retain the original unplaced fields. No relaxed instructions or raw-equal
windows are claimed.

Run from the repository root. The first command uses Python and the
pinned node. The rebuild also needs Linux x86-64, pyelftools 0.33, rustc
and Cargo 1.95.0 and the [locked allocator dependencies](../RE-011-i3918-evm-logdata-drops-raw-equal-115/Cargo.lock)
in the offline Cargo cache. It uses edition 2021, optimization level 3,
overflow checks, ThinLTO, two codegen units and LLVM inline threshold 180.

```sh
p=research/work-items/RE-011-i3922-request-store-115
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
RAYON_NUM_THREADS=2 python3 -B "$p/rebuild.py" --rebuild
python3 -B -m unittest discover -s tests -p test_evm_rpc_i3922_request_store_115.py
```

- Change type is non-UI. The [offline log](offline.log) covers two fresh
  compiler runs and two Rust tests. The tests exercise all eight empty
  prefix combinations, separate buffers and shared handle counts on both
  success and failed IP lookup. Only the test binary runs.
- [Raw differences, source digests, xrefs and unwind tables](records.json)
  include a same-size control swapping the first two readers. It differs
  at ten unmasked offsets. Every body also rejects truncation, an opcode
  flip, each individual missing field and each shifted reference.
- The `Table`, `prefix`, `db` and `flag` names are inferred. The
  Arc payload is opaque. The branch to the counter trap is checked
  statically. Nothing here establishes database contents, backend code,
  IP trust policy, whole-program linkage or a component gate.
