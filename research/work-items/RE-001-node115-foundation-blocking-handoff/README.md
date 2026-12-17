# RE-001 · Worker handoff from Foundation conditional blocking

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline follow-up to the [20 dispatch windows](../RE-001-node115-foundation-blocking/README.md). This resolves dependency calls from scheduler setup and reset. It adds no first-party credit.

## Observations and comparison

At `0x2453138` a scheduler setup calls `0x2b3b6d0`. This function loads the current handle, obtains a nonzero ID by retrying a locked exchange-add of 1 on zero, writes initial state 0xcc and points at `0x6449ec0`. It requests 256 bytes with flags 7, calls the spawner through `0x64e7718`, and has cleanup paths for the task cell, I/O error and runtime handle. All fourteen 510-byte scheduler setup routines lead to separate 685-byte handoff bodies and distinct tables. The verifier traces each direct call from the previously authenticated body. It also checks the two boxed worker-core release routines reached from setup and reset.

The fourteen tables have the same seven function addresses and end in the words 88, 32 and 48. Each of the 98 function pointers is resolved from the target ELF relative relocations, with corresponding method names and offsets from the rebuilt table. All seven method bodies were compared using a second codegen partition. Five qualify for the catalogue.

The 1,184-byte poll and 656-byte slow join-handle release have 226 and 103 raw differences respectively. All differences fall in recorded relocations or reviewed GOTTPOFF rewrites. Six fields across these two functions are R_X86_64_TPOFF32, outside the catalogue's originally supported set. The supplementary check compares the actual FS instructions and the -0x460 and -0x458 offsets against the rebuilt thread-local panic count and addends. The slow panic-count check at `0x5c9f140` independently reads FS:-0x460. The original replay excluded both bodies. The poll table's four case destinations are checked separately.

Using the default allocator yielded 711 bytes for the handoff. With jemalloc the rebuild was 685 bytes but offset 595 still differed. The unwind path at `0x2b3b922` takes the address of the error slot, while the optimized rebuild passed its contents. Retaining the destructor's function pointer preserves that ABI and reproduces the 209-byte destructor as well. The replays use the pinned Tokio 1.53.1 and tikv-jemallocator 0.6.0 candidates. These versions describe the rebuild only.

[Records](records.json) preserve the full FUNC and FDE comparisons and operand destinations. [Rebuilt bytes](rebuilt.hex) include the supplemental code. The first 22 dependency bodies total 10,756 bytes with 9,354 raw equal. Two more bodies were already registered. Further callees, the longer inline setup form, application work and whole-component identity remain open.

## Panic cleanup follow-up

The [supervised thread](../RE-001-node115-foundation-supervision/README.md)
rebuild resolved the same decrement and byte clear in the startup callback.
For the worker poll at `0x2b1f600` and join-handle release at `0x2b18580`,
the adjacent-pair check still rejected the first cleanup because the compiler
saved RDX in R12 between the stores. Both copies use exactly `49 89 d4`.
The comparison now requires the same optional move on both sides. Its bytes
remain outside the displacement masks. A corruption test covers every byte
of both the adjacent and interleaved forms.

Both offline replays reproduced the original source bytes and all prior records,
including the supplemental diagnostics. The additional two complete intervals
contribute 1,840 dependency bytes with 1,511 raw equal, bringing the packet
to 24 new dependency windows and 12,596 bytes. The target TLS offset, absolute
load, original ELF addends and symbol storage remain independently checked.

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-blocking-handoff
for rep in a b; do
    w=work/foundation-handoff-$rep
    CARGO_TARGET_DIR="$PWD/$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
      cargo +1.95.0 build --release --locked --offline -j2 --manifest-path "${p%-handoff}/Cargo.toml"
    CARGO_TARGET_DIR="$PWD/$w/allocator" cargo +1.95.0 build --release --locked --offline -j2 \
      --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    for units in 4 1; do
        bash "$p/build.sh" "$w/tokio/release/deps" "$w/allocator/release/deps" "$w/$units" "$units"
    done
    python3 -B "$p/verify.py" "$w/4" "$w/1"
done
```

[Offline log](validation.txt) records both replays. The comparison uses optimized PIC rlibs, overflow checks and driver ThinLTO. No captured executable ran.
