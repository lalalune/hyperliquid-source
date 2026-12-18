# RE-010 · #3919 · Upper exchange L1Map row builder

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit: `ba48174391`. All addresses are ELF virtual addresses.
Task slice: unrecovered exchange FDEs starting at or above `0x3800000`.
Changed files: this evidence packet, the `fp-exchange.json` registry shard and its index pins;
generated catalogue files are produced by `make catalogue`.

## Result

One new complete FDE, `[0x4dbf780, 0x4dbf950)`, 464 bytes. Two clean Rust
1.95.0 offline locked builds agree. **440/440 bytes outside six bound RELA
operands match.** No operands are placed into the source bytes. This is a
relocation-qualified comparison, not a raw-equal body or a whole-component
identity claim. The identity gate stays false and the denominator stays null.

The existing owned-inventory candidate named this function because its only
visible direct callers are exchange. The verifier pins the calls at
`0x54b1a79` in `0x54a9c70` and `0x54be0b7` in `0x54b66b0`, checks decoded
instruction boundaries and the callers' complete body hashes, and rechecks
their exchange panic Locations from the upper-closure packet. This establishes
an exchange-used specialization; it does not recover the value's domain name
or establish exclusive ownership of the generic L1Map implementation.

## Observations and reconstruction

- The vector has 24-byte rows. The key is an unsigned 64-bit word at offset 0;
  its remaining 16 bytes are moved without destructors.
- The branch at `+0x71` selects insertion sort below 21 rows, otherwise a
  GOT call to driftsort. Comparisons and 24-byte strides in the duplicate
  loop establish the unsigned key and row layout.
- Equal keys swap before removal. Stable sorting plus that swap preserves
  the **last** input value. The comparison at `+0x136` selects the small
  representation for at most 64 *distinct* rows. It shrinks a VecDeque;
  larger inputs use BTreeMap::from_iter.
- The independently authored row-builder source from
  `RE-010-i3919-exchange-l1map-from-rows` is reused under MIT with `(u64,u64)`
  as a layout stand-in for the value. The source is revalidated against this
  #115 FDE; no prior byte identity is inherited. A private wrapper reproduces
  the internal ABI's absent sret-pointer return in RAX.

The tests exercise 0/1/2, 20/21, 64/65 and 128 rows, reverse order,
nonadjacent duplicates, `u64::MAX`, and the representation threshold after
deduplication. They use the system allocator; only reconstruction code runs.
The comparison builds use the recorded jemalloc forwarding ABI with unresolved
externals and are **never executed**.

## Relocations and controls

| Source RELA offset | Destination | Bound identity |
| --- | --- | --- |
| `0x4c` | `0x580b3a0` | VecDeque::shrink_to, exact FDE |
| `0x88` | `0x53eea20` | insertion_sort_shift_left, exact FDE |
| `0x162` | `0x51601a0` | BTreeMap::from_iter, exact FDE |
| `0x18d` | `.got` `0x64e8048` → `0x4f42100` | driftsort_main, R_X86_64_RELATIVE and exact FDE |
| `0x1c4` | `.got` `0x64df4a0` → `0x635de30` | _rjem_sdallocx, R_X86_64_RELATIVE and exact FDE |
| `0x1cc` | PLT `0x63f0a50` → slot `0x64ee178` | _Unwind_Resume, .rela.plt JUMP_SLOT and undefined dynsym |

Every source RELA kind, offset, addend and full symbol stem is checked.
Every encoded destination is pinned, including the exact GOT slot. All 464
single-byte bit flips, six source-symbol substitutions, six redirects to
other valid destinations and a truncated source body are rejected. No
masked-twin substitution is used. The ELF hash is checked before analysis;
mutation controls bypass only that initial identity check to test the actual
comparator and binding rules.

The same build independently reproduces two **unclaimed library controls**:
160/160 raw-equal bytes at `0x53eea20` (rust-core) and 349/349 bytes outside
nine bound operands in the 385-byte `0x51601a0` FDE (rust-alloc). Both already
have registry entries, so neither is registered again or credited to exchange.
Two insertion-sort symbols alias identical raw bytes and RELA lists.

Limitations: helper closure is partial. An exploratory shrink_to build was
371 bytes versus the target's 362 bytes; that helper is not claimed or given
new comparison credit. The main function's call is bound to the exact target
FDE, but this packet does not independently reconstruct that helper body or
driftsort_main. Generic value naming, indirect/data callers, unwind metadata,
whole-component data/vtables and the exchange denominator remain open.

## Evidence

Change types: non-ui

Proof of change: [bindings.json](bindings.json) contains the complete target
bytes, unplaced source hashes, measured comparisons, exact relocation
bindings and pinned callers. [rebuilt.hex](rebuilt.hex) contains only compiler
object bytes. No node-derived source operands or raw-equality credit.

Test results: [offline.log](offline.log) records the packet verifier.
[checks.log](checks.log) records Rust tests, overlap checks and repository
checks, including baseline failures. `make verify` fails on the pre-existing
`RE-001-i11358-w11n11-metadata-content-gate/repository-test.log.gz` digest.
The older remaining-relocations test also fails on the starting registry
(138 eligible windows versus its archived 139); the two other focused
exchange test files pass. `make reproduce` passes. These failures are not
repaired by changing historical evidence. The full 3,399-file `make test`
run was started but is incomplete at packet creation; no pass is claimed. Native analysis used GNU objdump 2.42,
Capstone 5.0.7, Python/pyelftools and the repository's ELF/FDE parsers.
No REA server is connected and Ghidra is unavailable (`make doctor`);
installed static parsers and disassembly suffice for this bounded task.

Runtime logs: offline reconstruction/comparison logs only. No captured
binary execution, network node operation or private fixtures.

```sh
python3 research/work-items/RE-010-i3919-exchange-upper-row24/verify.py
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-010-i3919-exchange-upper-row24/probe/Cargo.toml -p base --features system-allocator --target-dir work/exchange115/upper-row24/tests
python3 tools/byte_window_overlaps.py
make verify test catalogue-check
```
