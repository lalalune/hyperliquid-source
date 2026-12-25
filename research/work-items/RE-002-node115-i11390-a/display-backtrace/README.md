# RE-002 #11390 · DisplayBacktrace callback tables and cleanups

Foundation, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3b67669df022cbaea45b0b29acb4bdd3d9dab73d. Addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: Two static runs agree on Python 3.12.3, pyelftools 0.33,
GNU ar 2.42, rustc 1.95.0 (59807616e). From repository root run

    p=research/work-items/RE-002-node115-i11390-a/display-backtrace
    python3 -B "$p/compare.py" | cmp - "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log contains the panic-backtrace replay digest,
object and linked bytes, relocation pairs, FDEs and LSDA comparisons.
No captured execution. Reuses the licensed Rust sysroot (MIT OR Apache-2.0)
and existing std-vtable, sysroot-thin and std-table link results without
a new build. The 447-byte formatter already matched in std-vtable.

Proof of change: The hook slot 0x64ec6b0 resolves to 0x5ca58d0.
The formatter references 17 and 88 byte messages and loads adjacent
40-byte tables at +172 and +289 (displacement offsets). Comparing only
file bytes would lose all five callbacks. Both object and ELF pointer
cells are zero before relocation. Match each object absolute reference
to its dynamic RELATIVE addend, checking offset, type and cardinality.

| Table | Size/alignment | Drop | FnOnce | Borrowed |
|---|---|---|---|---|
| 0x64c3a08 | 32/8 | 0x5c743a0 | 0x5c82450 | 0x5c817c0 |
| 0x64c3a30 | 56/8 | null | 0x5c824e0 | 0x5c817e0 |

## Implementation and comparison

Both filename adapters reach 0x5c9d050. Only the consuming adapter
calls the deallocator through 0x64df4a0 on ordinary and exceptional
paths. The separate drop has the same tail slot but its plain object
is 24 bytes against 21, excluded. The linked unwind trampoline
0x5ca53b0 calls slot +32. Frame FnOnce jumps to the borrowed entry.
S+A-P with no masks gives 23/26, 1/5 and 314/332 raw bytes for
sections 504, 558 and 506, then 363/363 placed. Their three FDEs
and the frame callback cleanup agree including the increment on unwind.

Plain sections 1708 and 555 are each six bytes longer than linked.
Encode cleanup sites from corresponding instruction boundaries, first
checking original exception tables. Formatter protection starts at
the header LEA and ends after the note write. Its landing offset moves
418 to 415. Filename protection covers argument setup and the direct
call at offsets [61,69), with landing offset moving 107 to 104.
Both unadjusted records fail. Each predicted record and table byte
has a bit flip control. Text checks include field and endpoint changes.

## Results and limitations

Controller overlap review candidates are 80 table bytes, 92 FDE bytes,
52 exception bytes including padding and 105 literal bytes. No new
text credit or gate requested. Cleanup predictions use the known
linked instruction layout. Dynamic imports, symbolization, full
allocator identity and runtime behavior remain open. Next trace
the frame callback's nested symbol table at 0x64c2f50.
