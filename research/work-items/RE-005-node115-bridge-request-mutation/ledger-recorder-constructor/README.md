# RE-005: the ledger-recorder constructor 0x51cf360, interpreted on output-flag combinations

- Component ID: bridge, withdrawals (#3917). The withdraw update of the
  finalized-withdrawal body `0x54f2840` reaches the recorder at state
  `+0xf58` (`self+0x798`). The two previous packets interpret the collector
  and recorder (`../ledger-recorder-emulation/`) and the end-of-block drain
  (`../ledger-recorder-drain/`). Both left open who builds `self`. They also
  left open the value of `rbp` at `0x51d0a80`, which fixes the shift byte,
  which configuration selects each recorder's mode, and which writer gets
  each name. This packet answers those questions by interpreting the
  constructor.
- Target release and full SHA-256: Linux x86-64 node #115, 105896032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: the repository base is in
  `offline.log`. There is no upstream source. `RecorderFlags`,
  `OutputMode`, `RECORDER_SLOTS`, `RecordingLedger::new` and the test are
  independently authored.
- Claim status: the rows are observations of target instructions
  interpreted by `tools/x86_115.py` under the stubs listed below. The stub
  contracts are assumptions. The flag names come from
  `RE-008-output-flags-path-115`. The lookup's meaning comes from
  `RE-015-replica-bucket-presence-115`. The meaning of byte `+0xaa`, of the
  two optional values and of the vector at `+0x398` is unresolved.
- Scope included and excluded: included is the normal path of the complete
  FDE `0x51cf360..0x51d0f70`. In the serve-evm-rpc arm, `0x5b57a00`
  (`0x5b57a00..0x5b57b46`) also runs as target bytes. Excluded are the
  writer helpers `0x1546700` and `0x1546000` (directory, clock and file
  handling), the lookup `0x154aa00`, `alloc::fmt::format`, the four
  database helpers of the RPC arm, the allocator, and unwinding (the
  landing pads after `0x51d0b6d`).

## Harness (assumptions, stated once)

- Arguments: RDI is a 0xb70-byte heap result, filled with a pattern. RSI is
  the 0x28-byte argument. Its `+0..+0x18` is the clearinghouse
  `Option<String>`, with i64::MIN for None. Bytes `+0x18..+0x23` are the
  setter bytes of RE-008: `+0x18`, the seven `write-*` flags at
  `+0x19..+0x1f`, `disable-output-file-buffering` at `+0x20`,
  `batch-by-block` at `+0x21`, `stream-with-block-info` at `+0x22` and
  `serve-evm-rpc` at `+0x23`. The bytes `+0x24..+0x27` are 0x77.
- GOT slot `0x64e0f88` (the global flush byte `0x64ffe50`) reads as a heap
  mirror byte. Memcpy (GLOB_DAT `0x64df508`) copies. The allocator
  (`0x6355830`) bumps an arena. Dealloc (`0x635de30`) records the freed
  bytes and size.
- `alloc::fmt::format` (`0x141e3a0`, slot `0x64df6e8`) decodes the Rust
  1.95 template bytes from the image. 0xc0 stands for the next argument,
  1..0x7f literal bytes follow, and 0 ends the template. Any other byte
  halts. Each argument must use formatter `0x5616320` and point at a
  `&str`. The stub returns an exact-capacity `String`.
- Writer helpers. `0x1546700` (slot `0x64e0f98`, given the name as a
  `&str`) returns 0xb0 bytes: the name copied as a `String`, a
  per-call pattern, and the function's own stores `+0xa8 = 0`
  (`0x1546969`) and `+0xaa = 0` (`0x1546970`). `0x1546000` (slot
  `0x64e0fa0`) stores `+0xa8 = 1` in its input (`0x1546046`) and moves the
  0xb0 bytes to its output (`0x154625e`).
- The lookup `0x154aa00` (slot `0x64e1058`) writes the row's
  `Option<String>`: None (first word i64::MIN), `""` (0, 1, 0) or
  `"bucket-a"`.
- The panic entry (`0x1680e80`, slot `0x64df6b8`) requires a static str
  (ESI = length * 2 + 1) and reports the text and the Location record.
- RPC arm: `0x57c4420`, `0x57c5cf0`, `0x57c58d0` and `0x57c6110` write
  marker words. `0x4e33ef0` returns an Arc with strong count 2.

## Evidence (observations)

`verify.py` checks 7 FDE extents, the two constructor calls through slot
`0x64e7428` (`0x2aec025` in `0x2aeaef0` and `0x2cb7645` in `0x2cb6500`, with
their FDEs), and 10 RELATIVE slots plus the flush GOT. It also checks 16
pinned instruction runs, among them the formatter shim `0x5616320` that
loads the `&str` and jumps through slot `0x64df720`. Further checks cover
the two templates, the panic text and Location, and every rbp writer in the
FDE. It derives `oracle.tsv`: 464 scenarios with 0 halts. Of these,
384 cover all 128 writer-flag sets in each of the three modes, 4 set both
mode flags, and 76 vary the other argument bytes and the lookup.

The mode. `0x51cf3ef` tests `batch-by-block`. If it is set, `bl = 1`, and
`stream-with-block-info` also set panics at `0x51d0aba`. Otherwise
`bl = cl + cl` (`0x51cf4ac`), 0 or 2. Every writer then takes the same
three-way branch:

| `bl` | Directory name | Mode word (recorder `+0xb0`) | Recorder behaviour |
|---|---|---|---|
| 0, neither flag | base name, allocated and copied inline | `0x8000000000000000` | event line |
| 1, `batch-by-block` | template `0x44aec9`, `{}_by_block` | (0, 8, 0), an empty vector | buffer, drained per block |
| 2, `stream-with-block-info` | template `0x4415a7`, `{}_streaming` | `0x8000000000000002` | block line |

Both flags set gives the panic "cannot set both batch_by_block and
stream_with_block_info" at `node/src/aux.rs:262:13` (Location `0x64a3660`).
It happens after the flush byte is stored and before any writer is built.
All four rows show this.

The eight recorders. The constructor builds the writers in flag order, on
the stack, and then gathers them into `rsp+0x620` (`0x51d073c..0x51d0800`).
From there `0x51d09a0` copies 0x640 bytes to `self+0x3b0`. In every row,
each slot holds the writer named below, moved intact, with byte `+0xaa`
set to 1 by the constructor (`0x51cf6ab` and the seven like it):

| Slot (`self+`) | Writer name | Enabled by argument byte | Drain writer |
|---|---|---|---|
| `0x3b0` | `node_trades` ("node_tra" at `0x51cf5a7` in event-line mode) | `+0x19` `write-trades` | `0x4e3cf00` |
| `0x478` | `node_fills` ("node_fil" at `0x51cf846`) | `+0x1a` `write-fills` | `0x4e3ad40` |
| `0x540` | `node_raw_book_diffs` | `+0x1b` `write-raw-book-diffs` | `0x4e3a3e0` |
| `0x608` | `node_twap_statuses` | `+0x1a`, the fills flag | `0x4e3d0e0` |
| `0x6d0` | `node_order_statuses` | `+0x1c` `write-order-statuses` | `0x4e398a0` |
| `0x798` (state `+0xf58`, the withdraw recorder) | `misc_events` ("misc_eve" at `0x51d0137`) | `+0x1d` `write-misc-events` | `0x4e3d4a0` |
| `0x860` | `hip3_oracle_updates` | `+0x1e` `write-hip3-oracle-updates` | `0x4e3c3c0` |
| `0x928` | `system_and_core_writer_actions` | `+0x1f` `write-system-and-core-writer-actions` | `0x4e39c60` |

A disabled slot gets only its first word, i64::MIN (None). The construction
order (the `order` column) differs from the slot order. TWAP statuses are
built right after fills, before raw book diffs. The drain visits slot
order. So the withdraw `LedgerUpdate` records are discarded unless
`write-misc-events` is set. When it is set, they go to the `misc_events`,
`misc_events_by_block` or `misc_events_streaming` writer.

The shift byte. `rbp` is written in the FDE only at `0x51cf38f` (the fills
byte), `0x51cf728` and `0x51cfde6` (i64::MIN), and at `0x51cf8bb` and
`0x51cfd44` (name pointers). Beyond those are the epilogue pop and two
landing-pad `lea`s. Every path passes `0x51cf728` (fills clear) or
`0x51cfde6` (after the TWAP writer). In all 460 rows that reach
`0x51d0a80`, rbp there is `0x8000000000000000`. rbx is the first word of
the lookup result at `rsp+0xf40` (`0x51d098a..0x51d0998`). So `self+0xb68 =
(lookup result is Some)`. An empty bucket string is present (rbx = 0, byte
1, nothing freed). A nonempty one is freed with its capacity right after.
This agrees with RE-015-replica-bucket-presence-115, which reached the same
rbp result by a conservative register traversal. Here it is executed.

The other members, as the rows show them:
- `self+0`, 0x398 bytes: with `serve-evm-rpc` clear, the first word is 2
  and the writer `evm_block_and_receipts` (`0x91fd49`) is at `+8`. With it
  set, the member is the 0x398 bytes of `0x5b57a00`. Its first word comes
  from `0x57c58d0`'s output (a stub word here). `+0xf8` comes from
  `0x57c6110` and `+0x1f0` from `0x57c5cf0`. The writer, named from
  `0x93ed59`, is at `+0x2e8` with `+0xaa = 1`.
- `self+0x398`: an empty vector (0, 8, 0).
- `self+0x9f0`, 0xf0 bytes: i64::MIN without a clearinghouse string.
  Otherwise the string is moved in, not freed. The writer
  `dex_user_clearinghouse_states` (`0x91c33c`) follows at `+0x18` with
  `+0xaa` left 0. Then come (0, 8, 0), a zero word, and the byte `+0xe8 =
  1`.
- `self+0xae0` and `+0xb18`: i64::MIN + 1 (`lea rax, [rbp+1]`) unless
  argument `+0x18` is set. With it set, each holds (0, 8, 0, 0, 15.0,
  0u32).
- `self+0xb58`: date word 0, so there is no block time.
- The global flush byte equals `disable-output-file-buffering` in every row.
- Never written, in three layout runs with two different fills:
  `+0xb50..+0xb58` (the block number), `+0xb5c..+0xb68` and
  `+0xb69..+0xb70`.

Byte controls (each patch must change the oracle):

| Control | Patch | Rows changed |
|---|---|---|
| flush `je` to `jne` | `0x51cf3de` 0x74 to 0x75 | 464 |
| conflict `jne` to `je` | `0x51cf3fc` 0x85 to 0x84 | 134 |
| `add cl, cl` to `or cl, cl` | `0x51cf4ac` 0x00 to 0x08 | 129 |
| trades block word `+1` | `0x51cf5ea` 0x02 to 0x01 | 65 |
| trades vector pointer 0x10 | `0x51cf45b` 0x08 to 0x10 | 65 |
| trades template `0x44aeca` | `0x51cf48d` 0x38 to 0x39 | 65 |
| "misc_eve" to "Nisc_eve" | `0x51d0139` 0x6d to 0x4e | 136 |
| misc_events `cmp bl, 1` | `0x51cfc3c` 0x02 to 0x01 | 132 |
| gather raw book from the TWAP slot | `0x51d077f`/`0x51d0780` to 0x1180 | 362 |
| rbp i64::MIN + 1 at `0x51cf728` | `0x51cf72a` 0x00 to 0x01 | 194 |
| rbp i64::MIN + 1 at `0x51cfde6` | `0x51cfde8` 0x00 to 0x01 | 266 |
| shift `setne` to `sete` | `0x51d0a85` 0x95 to 0x94 | 460 |
| date word 1 | `0x51d0a7c` 0x00 to 0x01 | 460 |
| None option `rbp + 2` | `0x51d08bf` 0x01 to 0x02 | 420 |

## Reproduce

From the repository root. This needs Python 3 (standard library only, plus
`tools/x86_115.py`) and Rust 1.95.0. The node binary is read as bytes and
never executed.

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-constructor/verify.py
cargo test --offline --locked --manifest-path src/bridge/Cargo.toml --test ledger_recorder_constructor_emulated
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-constructor/rust_mutants.py
(cd research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-constructor && sha256sum -c MANIFEST.sha256)
~~~

Pass `--write` to `verify.py` to regenerate `oracle.tsv` and `records.json`.

## Evidence

- Change types: non-ui
- Test results: `verify.py` PASS with 14/14 byte controls. The constructor
  test passes in debug and release. `rust_mutants.py` kills 12/12 mutants.
  The four sibling mutant scripts still kill all of theirs. See
  `offline.log`.
- Proof of change: this packet, and `RecorderFlags`, `OutputMode`,
  `RECORDER_SLOTS`, `MISC_EVENTS_SLOT`, `MODE_CONFLICT_PANIC` and
  `RecordingLedger::new` in `src/bridge/src/finalized_withdrawal.rs`, and
  `src/bridge/tests/ledger_recorder_constructor_emulated.rs`.
- Runtime logs: static interpretation only. There was no captured
  execution, networking, keys or datasets.

## Implementation and comparison

`OutputMode::from_flags` returns the panic text for both flags, and
otherwise the mode. `directory` adds the template suffix. `recorder_mode`
gives the `RecorderMode` the collector and the drain read.
`RecorderFlags::recorders` returns the eight slots in slot order, `None`
where the enabling byte is clear. `RecordingLedger::new` builds the
withdraw recorder from slot 5 through a caller-supplied `open`. It sets the
shift byte from the presence of the lookup result and leaves no block time.

`ledger_recorder_constructor_emulated.rs` compares all 464 rows. For each of
the 460 constructed rows, the 8 slots (directory and mode) equal the model's.
The 4 conflict rows equal its error. `RecordingLedger::new` reproduces slot
5, the shift byte and the missing block time in every row. A third test
checks that the rows cover the absent recorder and all three modes.

## Results and limitations

The metrics:
- 464/464 scenarios interpreted with 0 halts, 460 reaching `0x51d0a80`
- rbp at `0x51d0a80`: `0x8000000000000000` in 460/460 rows
- 8/8 slots bound to a name, an enabling byte and a drain writer
- 3/3 modes bound to a template and a mode word, plus the conflict panic
- 14/14 byte controls detected
- 3,680/3,680 model slots equal (460 rows times 8) and 4/4 panics
- 12/12 Rust mutants killed

This is interpretation of target bytes under stubbed callees. It is not
native execution and not binary equivalence. These remain open:
- the writer helpers `0x1546700`/`0x1546000`: path, clock and open
- the meaning of writer byte `+0xaa`, the vector at `+0x398`, the two
  optional values (`+0x18`, 15.0), and the clearinghouse member's tail
- the first word of the RPC variant, which `0x57c58d0` supplies
- how the 0xb70 bytes reach state `+0x7c0`. RE-008-output-setter-consumers-115
  copies them into a 0x4e38-byte box at `+0x7c0` (`0x548ce30`). That box
  is not yet tied to the `rbp` of `0x5486720`.

No progress gate is requested. Next question: is the box that `0x548ce30`
allocates the `rbp` that `0x5486720` uses at `0x5488e11`?
