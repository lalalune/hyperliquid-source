# RE-004 #3908 — side-two queue insertion at 0x24b96e0

Assets, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 708236c301. Can Rust reproduce the full minimum-heap push
from [the interpreter packet](../RE-004-node115-spot-quantity-heap-replay/)?

## Evidence

Original ELF VAs. The complete .eh_frame extent [0x24b96e0,0x24b989e)
(FDE 0xd16a40, CIE 0xca6ed8) and rustc STT_FUNC are both 446 bytes.
438 bytes agree raw. The only differences are the two R_X86_64_GOTPCREL
fields below, width four, addend -4. Independently calculating slot + A - P
with those two fixed slot assignments yields the target hash. No opcode,
branch, padding or other field is normalized.

| Instruction | Field offset | Slot | Binding |
| --- | --- | --- | --- |
| 0x24b9700 | 0x22 | 0x64e5c18 | RELATIVE to 0x43bbc60, grow |
| 0x24b982e | 0x150 | 0x64dfb50 | GLOB_DAT, undefined memcmp |

The full .text E8 scan gives nine direct calls. Each decodes from its
enclosing FDE start. See `census.json` for sites, bytes and caller starts.
For example 0x2d31517 passes the owner in rdi and the row at rsp+64 in
rsi. The only other same-length FDE matches with those masks are 0x4545660
and 0x4ecb990, both referencing the same slots. Only 0x24b96e0 is registered
here, following its spot schedule use in the assets mapped inventory.
The common implementation may serve other components.

## Implementation and comparison

[The prior BinaryHeap probe](../RE-004-node115-part-assets-15-proof/)
produces 437 bytes. The independent MIT Rust in `queue.rs` represents
the three owner words explicitly. It appends a 40-byte entry, then
reads back the appended row and sifts it in a separate inline function.
Combining these steps in one function gave 448 bytes. A guard restores the
entry at the final index. The observed signed date and unsigned subfields
at +8, +12 and +16 sort before the 20 account bytes at +20, then the
unsigned key at +0. Names and original generic types are inferred.

`bodies.bin` holds the unlinked compiler section. `census.py` compares
two builds, checks both target slots against .rela.dyn and rejects
opcode corruption, truncation and a redirected masked call. The object
CIE and the FDE programs after removing trailing CFA nops agree. Raw
FDE size differs by four padding bytes and link-time references differ.
No LSDA, vtable or separate constant operand occurs here.

## Reproduce

From the checkout root on Linux x86-64 with Python 3, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0 (LLVM 22.1.2), run the following.
Only the independently compiled tests execute. No Cargo dependencies.

```sh
p=research/work-items/RE-004-node115-heap-push
python3 -B "$p/census.py"  # --generate writes bodies.bin and census.json
python3 -B research/work-items/RE-004-node115-spot-quantity-heap-replay/verify.py --check
rustc +1.95.0 -O --edition 2021 -C overflow-checks=yes --test "$p/replay.rs" -o work/heap-vectors
work/heap-vectors --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Before first registration only, run `python3 -B "$p/register.py"`
and `make catalogue` to register through the census and shard tools.

## Results and limitations

`offline.log` records the regenerated vector hash and both passing tests.
`replay.rs` adapts the original heap vector tests to this implementation
with Vec reserve for successful growth. All 2,048 rows of cases agree,
including 1,039 growths, empty queues, signed extremes, account and key
ties, and 512 unordered inputs. All 2,048 modified expectations fail.
Allocation failure, actual libc and allocator implementations, caller
equivalence, indirect users and linked unwind placement remain open.
No gate requested. Next compare the caller pair at 0x2d30830 and 0x2d30eb0.
