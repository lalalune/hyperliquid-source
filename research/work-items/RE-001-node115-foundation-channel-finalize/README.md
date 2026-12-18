# RE-001 #3906 | What is the finalizer behind slot 0x64e4ca0?

Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `1183c359e4`. Static evidence only. This follows the
164 vs 326 byte mismatch in the [sender comparison](../RE-001-node115-foundation-counted-drops/).
One new rust-alloc dependency window. No first-party or gate change.

## Observations

ELF VAs, end exclusive. In each of 0x4de74b0, 0x51af5c0, 0x57d6fe0,
0x5a3ba30 and 0x5b0a910 a normal and a cleanup call use the same
R_X86_64_RELATIVE slot, 0x64e4ca0. It names the complete FDE
**0x5a8c3e0..0x5a8c526**. [offline.log](offline.log) lists the ten sites.

The finalizer loads the allocation pointer, passes +0x1a0 and +0x80 to
0x5819960, and loops for tag 1 with a nonzero second word. It decrements
through that word. On the last reference it calls through 0x64e4cb8
(0x5a8e7c0). The exit has another conditional release. It frees linked
0x120-byte blocks starting at +0x1a8, following +0x108 within each block.
A non-null vtable at +0x100 dispatches through +0x18. After the sentinel
check and final weak decrement the allocation release passes size 0x200
and flags 7. Exceptional exits include the waker and weak cleanup.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Capstone 5.0.7, pyelftools 0.33.
Run from the repository root, fetching only if the locked cache is cold.

```sh
d=research/work-items/RE-001-node115-foundation-channel-finalize
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml
python3 "$d/compare.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5a8c3e0 --stop-address=0x5a8c526 artifacts/node/115/hl-node
```

[compare.py](compare.py) reuses the checked RE-008 Cargo manifests and
lockfile in work/ with [lib.rs](lib.rs) and [main.rs](main.rs). Only the
three release functions are retained explicitly. The release profile
uses Tokio 1.53.1, tikv-jemallocator 0.6.0, overflow checks, ThinLTO,
four codegen units and retained linker relocations. The two selected
builds recompile the local crates with cached dependencies and must
produce identical linked files. No captured or compiled binary is run.
To regenerate, use `python3 "$d/compare.py" --register` then `make catalogue`.

## Comparison and limitations

| LLVM options on final crate | Finalizer extent |
|---|---|
| Defaults | 164 |
| Inline threshold 300, rotation max header size 8 | 360 |
| Inline threshold 300, rotation max header size 4 | 326 |

The defaults leave the channel drop out of line. The 360-byte build
duplicates the initial pop. These are experimental code generation
settings. They do not establish the original flags. The selected
[linked body](bodies.bin) matches 302/326 bytes raw and 294/294 outside
eight four-byte PLT32 or GOTPCREL operands with addend -4. One qualified
match, zero raw-equal, zero unmatched in the selected comparison.
[windows.json](windows.json) pins all fields, symbols and destinations.
The comparator rejects every low-bit flip including displacements,
truncation and trailing INT3. LSDA bytes through the type table base
agree. The source FDE has four additional DW_CFA_nop bytes, with
the remaining CFI equal. CIE, personality and placement remain open.

The same build reproduces the 438-byte queue pop and 57-byte message
finalizer outside their own relocations. Neither earns additional credit.
A Tokio unbounded channel of Arc<Vec<u8>> is a layout witness. Actual
message type, helper destinations beyond that comparison, waker target,
allocator implementation, whole-ELF and runtime identity remain open.
Next follow the 88-byte channel at 0x5a8d420 into 0x5a42870.
