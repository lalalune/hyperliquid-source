# RE-006 #3915 · TWAP ring removal through both indices

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. MIT. Static observation
and Rust layout inference. Can the same build that dispatches secondary
and live removals account for their two distinct ring implementations?

## Evidence

The [parent](../README.md) checked removal helpers outside RELA fields.
Here two clean builds of its unchanged secondary.rs and pinned mymap.rs
link the compiler symbols through six caller sites into four complete
removals and their shared search and shift bodies. ELF VAs below use
exclusive ends from .eh_frame. [comparison.json](comparison.json) preserves
the incoming call bytes, FDE coordinates, compiler symbols, field tuples,
destinations, unplaced and target bytes and every raw difference.

| Caller and call offsets | Removal | Binary search | Wrapped copy |
|---|---|---|---|
| 0x5a11970 +0x6a,+0xc9 | 0x4ddcd70..0x4ddd0af | 0x57f4350..0x57f4487 | 0x580d190..0x580d486 |
| 0x5a11b80 +0x6a,+0xc9 | 0x4ddbc50..0x4ddbf8f | same | same |
| 0x5a10560 +0x1af | 0x4dde450..0x4dde7db | 0x57f36b0..0x57f37cb | 0x580c850..0x580ca86 |
| 0x5a10250 +0x1af | 0x4ddfa30..0x4ddfdbb | same | same |

Both secondary outer storage arms use one inner removal per specialization.
The unsigned ID searches are raw equal. A ring hit can shift either side
of the selected element. The compiler uses distinct 96-byte secondary and
112-byte live pairs, with nine memmove GOT references per wrap_copy.
All 18 point to GLOB_DAT 0x64df568. The four final calls reach
0x63f0a50 whose PLT jump uses _Unwind_Resume JUMP_SLOT 0x64ee178.

## Implementation and comparison

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.32
and rustc 1.95.0. No Cargo graph or linked node. The replay uses edition
2024, rlib, 256 codegen units, opt-level 3, overflow checks, PIE,
save-temps and LLVM inline threshold 250. Only host tests execute.

```sh
mkdir -p work
d=research/work-items/RE-006-i3915-twap-secondary/ring-call-closure
PYTHONPATH=work/elf3915 python3 -u "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write to regenerate comparison.json. The optional work/elf3915
directory holds pyelftools when absent from the interpreter.
[offline.log](offline.log) records six passing tests. The added test
uses eight physical heads, all eight hits and two misses on each ring,
including the unsigned high bit and maximum. It checks returned payloads
and every remaining key and record against the original sequence.
The fixture runs separately from the optimized comparison.

## Results and limitations

5,264/5,394 raw bytes equal across eight distinct FDEs. All 5,394 agree
after placing 24 PLT32 and 18 GOTPCREL fields as destination - 4 - field VA
using the recorded target layout. No masks. Each byte flip and each
eight-byte destination displacement breaks equality. Existing foundation
and rust-alloc windows overlap these bodies. Request no registrations or
gate change. This adds joint call evidence only.

Tree calls are placed from observed destinations. Their implementations
remain open in this build. The BTree removals have unequal lengths,
collectors differ at 233 or 218 non-field bytes and dying_next at 770 or
771. See excluded in the JSON for each VA. No transitive allocator,
dynamic implementation, unwind metadata, full caller, vtable or ELF
identity claim. Next isolate code generation for the two dying_next bodies.
