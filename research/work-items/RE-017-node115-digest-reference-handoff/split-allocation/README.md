# RE-009 #3923 ABCI flat history split allocation failure

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 7c10be2fdfe89beb321fb027711afa68374be14a. Static ELF VAs.

## Evidence

Change types: non-ui
Proof of change: split-panic stopped at the bounds and unwrap branches.
The same FDEs at 0x4de4560 and 0x4de55d0 compute 80 times suffix count
at +0xcf. Both load 0x19999999999999a and decrement before unsigned
comparison. The linked VoteHistory::split_off loads the final limit
directly. For excess count, edi is zero and handle_error selects
capacity_overflow even if the byte product wrapped to zero. Zero count
itself skips allocation with pointer value 8. Nonzero requests pass
the byte count in rdi. A null result reloads that count into rsi with
edi set to 8. The same error slot 0x64df498 now selects handle_alloc_error.
This describes compiled defenses without assuming arbitrary lengths
can arise in a well-formed deque.

Runtime logs: results.json and layout.log. From repository root with
Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42, Rust/Cargo 1.95.0

    p=research/work-items/RE-017-node115-digest-reference-handoff/split-allocation
    python3 -B "$p/verify.py" | diff -u "$p/results.json" -
    bash "$p/check.sh" | diff -u "$p/layout.log" -

## Comparison

Test results: two clean offline locked release builds of ../history-rank
(ThinLTO, checked overflow) agree on extracted records. Caller hashes
checked against ../split-panic. GNU nm symbol sizes agree with compiler
FDEs. Complete helper FDEs compared below. Raw offsets are zero-based.
Only decoded RIP disp32 fields may differ. All 82 single-bit mutations
outside those fields rejected, one per byte. Caller slices retain raw
bytes and disassembly separately with no caller match claimed.

| Helper | VA | Bytes | Raw differences |
| --- | --- | ---: | ---: |
| handle_error | 0x141e264 | 21 | 8 |
| capacity_overflow | 0x141e280 | 29 | 11 |
| handle_alloc_error | 0x141e251 | 19 | 4 |
| __rust_alloc_error_handler | 0x5c827a0 | 19 | 3 |
| rust_oom | 0x5c9af00 | 26 | 3 |

The overflow literal, location bytes and relocated path agree at
raw_vec/mod.rs line 28 column 5, feeding panic_fmt at 0x1680e80.
Two argument swaps on the other path restore alignment then size at
rust_oom. The separate release rlib probe uses the production HistoryRow
in Layout::array without allocating. Seven controls cover zero, one,
both sides of 115292150460684697, that limit itself, a wrapping product
and usize::MAX. All agreed with the native guard.

No captured execution, unwind validation, gate or new registration.
The final rust_oom call to 0x5c78370 is recorded only. Successful allocation
reaches 0x6355830 versus the compiler's dynamic malloc slot. Next compare
the two copy spans after allocation, including a cutoff at the wrap.
