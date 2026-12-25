# RE-002 #11363 · Panic hook and panic count links

Foundation, Rust std/core dependencies. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 333834b95c62ddfa91dbbf9ea881ada82ec4404a. Static only.

## Evidence

Change types: non-ui

Proof of change: std-panic-payloads compared panic_with_hook with 23
relocation fields excluded. Replaying that packet reproduced its 63
differing bytes. Here all 476 bytes from ELF VA 0x5c9b316 to 0x5c9b4f2
exclusive compare equal after placement, including all 23 fields.
The call through 0x64ec948 reaches 0x5c9f150. Its 50-byte FDE matches
after placing the global counter slot. The increment uses LOCK INC,
tests the local flag at FS-0x458, increments FS-0x460 on the local
update path and stores the flag at FS-0x458. The hook clears that same
flag at 0x5c9b3e7. These operands constrain the local 16-byte object
relative to the thread pointer. They do not determine the full TLS layout.

| GOT VA | RELATIVE VA | Addend | Compiler reference |
|---|---|---|---|
| 0x64ec948 | 0x15b6b8 | 0x5c9f150 | increase |
| 0x64ec5a8 | 0x15b1f0 | 0x64fffc8 | HOOK, two uses |
| 0x64ec930 | 0x15b670 | 0x5c9b059 | default_hook |
| 0x64ec6f8 | 0x15b478 | 0x5c825b0 | rust_panic |
| 0x64ec6d0 | 0x15b448 | 0x5c844a0 | read_contended |
| 0x64e02e8 | 0x137268 | 0x5c9b050 | abort |
| 0x64df4c0 | 0x134a18 | 0x1680cab | panic_in_cleanup |
| 0x64dfe90 | 0x136680 | 0x6500090 | GLOBAL_PANIC_COUNT |

Runtime logs: records.json includes compiler relocations, hashes, raw
target and trial comparisons, FDE rows, placement origins and decoded
linked.hex offsets. Propose the eight 8-byte words and eight 24-byte
records above only. The 24-byte HOOK and 8-byte counter are NOBITS.
The two merged format strings at 0x447421 and 0x44c08b and abort
message at 0x949bb4 match all 150 bytes and are already catalogued.

## Reproduce

Use Linux x86-64, Python 3.12.3, binutils 2.42, rustc 1.95.0 (59807616e),
bundled rust-lld and libgcc_s.so.1. Reuse chrono-writer-relocations
glue.rs and release dependencies under original licenses. From root run

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/std-hook-links
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/hook11363.json
cmp work/hook11363.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Two ThinLTO builds use opt-level 3, 16 CGUs, PIE and overflow checks.
Link all glue CGUs as a nonexecuted probe with unresolved symbols allowed,
no relaxation and Unwind_Resume PLT placement at 0x63f0a50. Place named
text and BSS sections together. Use a 0x430 TLS spacer for this probe.
Trial GOT 0x6480000 and string pool 0x400000 leave 30 hook bytes unequal.
Relink per slot and merged string, taking only each corresponding four-byte
linker field. No target bytes or masks enter the placed hook or count.
These are conditional placements across links, not one reproduced ELF.

## Results and limitations

Test results: Both builds agree. Among 12 additional trial FDEs (1249
bytes), 0x5ca73a0 matches raw and 11 match only outside PC32, PLT32,
GOTPCREL and TPOFF32 fields (1037 bytes checked across 12). With the
placed count replacing its trial and the placed hook included, three of
13 match entirely and ten remain normalized only. No unmatched FDE in
this sample. Increasing TLS padding by 16 moves the hook operand to
-0x468. Moving HOOK by eight leaves code unchanged and changes its
RELATIVE addend. All 32 data endpoint mutations differ.

Base make verify failed on src/evm-rpc/src/handlers.rs (6c0c0153
versus 719ad74e pinned in RE-011-i3922-evm-rpc-rebuild-slot-text and RE-011-i3922-tx-index-text-115
manifests). Base make catalogue-check reported
stale research/catalogue/components.json. No gate requested. Receiver
dispatch, nested callee links and whole ELF remain open. Next follow
the default_hook relocation set at 0x5c9b059.
