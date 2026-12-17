# RE-012: does the 383-byte #115 rejection encoder of db8a8607b9 hold up when re-derived from #115 alone?

- Component ID: transport (issue #3911), task RE-012.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `83a32ff517a5858fc2eef3dd6b62c1e1c7363f85` (origin/main).
- Subject: `research/work-items/RE-012-node115-transport-rejection-encode`
  (commit `db8a8607b9`): `rebuilt.hex` SHA-256
  `d704c1c74bf574de4888e4f1387d3e6fec82067c1cd91e3faab028b6ad9e66c2`, `records.json`
  `701fcc730100c1ea44c04565c8e36f35fad3a88ed1317b47896d09c2af970c4a`. `verify.py`
  refuses other inputs. It imports nothing from the subject or its replay helper.
- Claim status: observation for the recomputed comparison, the field resolutions,
  the target facts and the interpreted vectors. The symbol names of #115 targets
  are inferences supported by the listed byte facts, not symbols in the binary
  (except `_Unwind_Resume`, `clock_gettime` and `syscall`, which are dynamic
  symbols). Unresolved items are listed at the end.
- Scope included: the encoder FDE `0x58619b0..0x5861b2f` (383 B) on its normal
  return path, its 18 relocation fields and their #115 targets, the jump table
  `0x935dc0`, the caller `0x5a645e0`'s mode argument, the encoder's and helper's
  reference censuses, and the Rust frame writer `net_utils::tcp::write`. Excluded:
  the landing pad `0x5861aec..0x5861b2f` (decoded, not interpreted), the bodies of
  the helper `0x4e49fc0` and of `Once::call` (stubbed), the object build itself
  (the subject's two ThinLTO builds are not repeated here).

## Answer

**(a) The byte claims reproduce exactly.** Over the 383 bytes, 325 are raw-equal.
The 18 four-byte fields of `records.json` mask 72 bytes; the other 311 are all
equal. All 58 differing bytes lie inside fields (the other 14 masked bytes happen
to be equal; every source field is zero). Each field is the last four bytes of
its #115 instruction, and each relocation kind fits that instruction: 8 PLT32
fields are `call rel32`, 4 GOTPCREL fields are `call [rip + slot]` into `.got`,
6 PC32 fields are `lea`/`mov [rip + disp]`. Solving `S + A - P` (or reading the
slot's RELATIVE value) gives one #115 address per object symbol and different
addresses for different symbols. The argument cell resolves to `0x64f01c0` from
three fields: `lea` at `0x5861ab1` (-4) and the two +20 fields at `0x5861a21` and
`0x5861ac2`, which reach the Once word `0x64f01d8` = S + 24.

| Object symbol | #115 target | Fact read from #115 bytes |
| --- | --- | --- |
| `Timespec::now` (x2) | `0x5c842e0` | first call through GLOB_DAT `clock_gettime` (`0x64e1248`); `cmp rdx, 0x3b9aca00` |
| `encode_in_place` | `0x4e49fc0` | FDE start; its only rel32 caller is `0x58619e0`; `mov r15, [rsi]`, `test edx, edx` |
| `Timespec::sub_timespec` | `0x5c84210` | nanosecond borrow `lea eax, [r8 + 0x3b9aca00]`, carry `add eax, 0xc4653600` |
| `ARGUMENTS` (x3) | `0x64f01c0` | `.data`; u32 at +24 is 3 in the file (Once not complete); passed as `Once::call` rdi |
| `.rodata` table | `0x935dc0` | eight entries to `0x58619b0` + 241,241,241,205,241,233,241,215 = `cleanup_offsets` |
| `_rjem_sdallocx` (x2) | slot `0x64df4a0` -> `0x635de30` | `endbr64; cmp rsi, 0x1000; test edx, edx`; the 67-byte EncodeError destructor frees through the same slot |
| `drop_in_place<io::Error>` | `0x57e1970` | `mov eax, edi; and eax, 3`; custom box at `[rdi - 1]`, vtable at `[rdi + 7]` |
| anon (closure vtable) | `0x63fe250` | `.data.rel.ro` {drop none, size 8, align 8, `0x1568980`, `0x155fd80`} |
| anon (Location) | `0x63fe278` | `library/std/src/sync/once.rs:219:20` |
| `Once::call` | slot `0x64df9f0` -> `0x5c87d50` | `lock cmpxchg` on the u32 state; 4 x `mov edi, 0xca` (futex) with GLOB_DAT `syscall`; `call [rax + 0x20]` (closure `call_mut`) |
| `_Unwind_Resume` (x2) | `0x63f0a50` | `.plt` stub `jmp [0x64ee178]`, JUMP_SLOT `_Unwind_Resume` |
| `drop_in_place<EncodeError>` | `0x57e1e70` | 67-byte FDE; table `0x93578c` frees only tags 3 (String), 5 (tail call `0x57e1970`), 7 (16 bytes) |
| `panic_in_cleanup` | slot `0x64df4c0` -> `0x1680cab` | loads the 36-byte "panic in a destructor during cleanup" |

**(b) The interpreted encoder returns the helper's Vec unchanged on tag 8 and
`Vec::new()` after releasing the error on tags 0..7.** `tools/x86_115.py` runs
`0x58619b0` from entry to return for 23 results (`vectors.tsv`). Every row calls
the clock, the helper, the clock again and `sub_timespec(&end, &start)` in that
order. The helper gets `&slot` (`rsp+0x20`) holding the greeting reference and
the mode byte. Mode-0 rows (13): tags 0, 1, 2, 4, 6 leave {cap 0, ptr 1, len 0}
and call nothing else. Tag 3 frees the String (`sdallocx(ptr, cap 8, 0)`) and,
with capacity 0, frees nothing. Tag 5 calls `drop_in_place<io::Error>` once with
the repr word at +0x10. Tag 7 frees the box at +8 with size 16. Tag 8 returns
the helper's {cap, ptr, len} as is (four payloads, no free). Mode-1 rows (10)
add `Once::call(0x64f01d8, force, &closure, 0x63fe250, 0x63fe278)` after
`sub_timespec` and before the error release when the Once word is 3, and nothing
when it is 0. Mode 1 is unreachable from #115's only caller: the rel32 census
finds one call to `0x58619b0` (`0x5a646b2`, no `lea` or RELATIVE reference), its
`edx` is `movzx edx, al` with `al` from `xor eax, eax` (`0x5a64656`) or from
future+0x491 (`0x5a64693`), and the only write that can cover +0x491 in that FDE
is `mov word ptr [rbx + 0x490], 0` (`0x5a64647`).

The Rust test `rejection_encoder_rows_are_the_frame_bodies` in
`src/net-utils/tests/tcp_greeting_write.rs` reads every mode-0 row and writes
the same result through `net_utils::tcp::write`: tag 8 as the rejection greeting
whose one-byte encoding is the row's vector (`write_rejection_greeting`, the
outlined instance) or as raw bytes, tags 0..7 as a value whose first encode pass
returns that `EncodeError` variant (`write_bincode`), checking `tag()` against
the row. Each frame is `len_be32, 0, out_bytes` of its row. It also binds the
release events: the String's capacity equals the tag-3 free size (0 means no
free), `size_of::<SystemTime>()` equals the tag-7 size 16, and the I/O payload
is dropped exactly as many times as the row calls `drop_in_place<io::Error>`.

**(c) Controls.** `controls.tsv`: two byte flips of `rebuilt.hex` (a
non-relocation byte: 324/383 raw, 310/311; an equal masked byte: 324/383 raw,
311/311) and five record corruptions (field shifted by one, two symbols swapped,
+20 addend set to -4, two kinds changed), all rejected by the field
resolution. Eight encoder byte patches and three jump-table entry patches change
3..23 of 23 vector rows; the helper-slot patch (`rsp+0x28`) is refused on every
row and `cmp rcx, 7` refuses the six tag-8 rows (table index 8 is past the
table).
`rust_controls.py` rewrites `encode` four ways (error tag sent as the body,
error forgotten, Ok vector truncated, Ok vector replaced by `Vec::new()`); each
must fail the Rust test (`rust-controls.log`).

**Finding: the Rust test that db8a8607b9 added shared a traffic key.**
`rejection_io_error_is_released_once_before_the_frame_write` wrote its 5-byte
empty frame on `(192.0.2.118, 4115)`. `Stream::new` takes its traffic counters
from a registry keyed by address and port (`Traffic::get(direction, ip, port)`),
and `compression_uses_encoded_size_and_listener_port` asserts that its own
4115 stream's `requested` total equals its wire length. Whenever the I/O test
wrote first, that assertion saw 1034 against 1029 (`port-collision.log`: 7 of 16
runs of the test binary failed with the new test skipped, 3 of 12 with it). The
I/O test now uses port 4120, which no other test in the binary uses: 16 of 16
runs pass with the new test skipped and 16 of 16 with it. No #115 claim of the
subject depends on that port.

## Reproduce

Ubuntu 24.04 x86-64, Python 3.12.3, Capstone 5.0.7, NumPy 2.3.5,
cargo/rustc 1.95.0, `tools/x86_115.py` SHA-256
`9bcfa7339e2ba137e47f7be9172dc14fd22a135e5352e9647961a9e97b346a0f`. From the
repository root with the pinned artifact hydrated; the binary is only read.

```sh
p=research/work-items/RE-012-node115-rejection-encode-validation
python3 $p/verify.py                  # re-derives comparison.tsv, facts.tsv, vectors.tsv, controls.tsv (~2 s)
python3 $p/rust_controls.py --check   # 4 mutants of net_utils::tcp::write::encode must fail (restores write.rs)
(cd src/net-utils && cargo test --offline --features async-tcp --test tcp_greeting_write)
python3 -m unittest tests/test_node115_rejection_encode_validation.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates the tables. Stubs: the clock returns (100 s, 5 ns)
then (103 s, 7 ns) for `CLOCK_MONOTONIC` only; the helper checks its arguments and
writes the 32-byte Result (tag, then three payload words); `sub_timespec` checks
`&end`, `&start` and writes Ok(3 s, 2 ns); the sdallocx, `drop_in_place<io::Error>`
and `Once::call` stubs record their arguments (`Once::call` also checks the
closure environment holds `&0x64f01c0`); the panic slot is fatal. The Once word
is served at `0x64f01d8` per row; the jump table is read from `.rodata` (the
table controls serve patched entries).

## Evidence

- `comparison.tsv`: 10 metrics, 18 field rows (offset, #115 instruction, form,
  addend, kind, symbol, effective address, solved target), 13 target rows with
  their facts, and the table row.
- `facts.tsv`: the encoder FDE, the reference censuses of `0x58619b0` and
  `0x4e49fc0`, and the caller's mode argument (six instructions and the census
  of writes covering future+0x491).
- `vectors.tsv`: 23 rows (13 mode 0, 10 mode 1).
- `controls.tsv`: 7 comparison/record controls and 11 emulation controls.
- `rust_controls.py`, `rust-controls.log`: 4 Rust mutants.
- `port-collision.log`: result-line counts of the test binary before and after
  the port change (16 runs each; an earlier 12-run probe names the failing
  assertion, `tests/tcp_greeting_write.rs:191`).

## Results and limitations

| Metric | Value |
| --- | --- |
| Raw-equal bytes | 325 / 383 |
| Non-relocation bytes equal | 311 / 311 |
| Differing bytes outside the 18 fields | 0 / 58 |
| Fields whose kind fits the #115 instruction | 18 / 18 |
| Object symbols with one #115 address (named / anon) | 11 / 11, 2 / 2 |
| #115 targets with a byte-level identity fact | 13 / 13 |
| Interpreted result rows (mode 0 / mode 1) | 13 / 10 |
| Mode-0 rows matched by the Rust frame body | 13 / 13 |
| Emulation and record controls that change or refuse | 18 / 18 |
| Rust mutants killed | 4 / 4 |
| `tcp_greeting_write` runs passing, port 4115 / 4120 (new test skipped) | 9 / 16, 16 / 16 |

Limitations and open items:

- The identity facts are fingerprints. They show that each target is the kind
  of function or datum the object names (a futex Once, a sized free, a clock
  read), not that it is that exact symbol; local Rust functions carry no names
  in #115.
- The helper `0x4e49fc0` (534 B) and `Once::call` are stubbed; the Result layout
  the helper stub writes (tag word, payload at +8/+0x10/+0x18) is read off the
  encoder's arms and the 67-byte destructor, not off the helper.
- The landing pad (`0x5861aec`: frees an Ok Vec, or drops the EncodeError when
  r12b is set, then `_Unwind_Resume`) is not interpreted, and no unwinding test
  is added.
- Error rows reach `encode` through `write_bincode` (the inlined instance): no
  public API feeds a failing value to the outlined instance that
  `write_rejection_greeting` uses. Both instances share `encode`'s body.
- Mode-1 rows are #115-only; the Rust test does not run the blocking path here.
- The object side of the comparison (`rebuilt.hex`, `records.json`) is taken as
  committed; this packet does not rebuild it.

No progress gate is requested; the transport gates stay false. Next question:
does e122cba201's IpSemaphore constructor packet hold when its profiled per-IP
mutex layout is re-derived from #115 alone?
