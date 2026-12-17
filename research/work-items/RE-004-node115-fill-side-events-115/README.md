# RE-004: Does node #115 call the perp volume writer once per fill side, and what writes the fill marker?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `b21fc67d3afb4c3501ee65a85670e7b985cf4b0d` at packet start.
- Claim status: **observation** for the instruction bytes, FDE extents, RELA slot targets, the
  two byte censuses and every interpreted output below; **inference** for the names incoming
  (taker) order, resting (maker) order and DEX index; **unresolved** items are listed at the end.
- Scope included: the event producers `0x276d4d0` and `0x5b02270` and the event processors
  `0x2419810`, `0x593a7a0` and `0x593b2f0`, interpreted from entry to return, with the fill
  clones `0x2370c80`, `0x294b130`, `0x4fcef30`, `0x296d3c0` and `0x50a8630` run as target code.
  Byte facts for the match step `0x23f5460`, the side-record builder `0x22efec0`, the operation
  `0x23ea310` and the wrapper `0x2c3cb80`.
- Scope excluded: interpretation of `0x23f5460`, `0x23ebea0`, `0x23ea310` and `0x2c3cb80`; the
  other 7 callers of `0x276d4d0` and the 16 callers of `0x5b02270`, whose fills may come from
  other constructors; the `r8d != 0` path that first pushes a tag-5 event; the writer body
  (`RE-004-node115-volume-maker-lane-115` interprets it); the output push bodies; spot fills
  (0x2c8-byte events, marker at payload `+0x284`).

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

`RE-004-node115-volume-maker-lane-115` showed that the writer `0x44896f0` adds a fill side's
amount to lane `(marker == side)`, with the marker read from fill `+0x274`. It left two
questions open: does each fill reach the writer once for each side, and what is the marker?

## Reproduce

From the repository root, with Python 3.12 and the pinned artifact:

```sh
python3 research/work-items/RE-004-node115-fill-side-events-115/verify.py
(cd research/work-items/RE-004-node115-fill-side-events-115 && sha256sum -c MANIFEST.sha256)
```

`verify.py` uses the standard library, `chain.py` and `tools/x86_115.py` (SHA-256
`9bcfa733...346a0f`). It reads the ELF bytes and never executes the binary. It runs in about
1.5 s. Without `--write`, `records.json` must equal the regenerated text. `validation.txt` is
its output. Disassembly text in the byte facts is from Ubuntu LLVM 18.1.3 `llvm-objdump`.

## Evidence

### The match step writes the incoming order's side byte to fill `+0x274` (static)

- Registers in `0x23f5460`: `r14 = rcx` (`0x23f5471`), `rbp = rdx`, the resting slab entry
  (`0x23f5474`), and `r13 = r8`, the incoming order (`0x23f54a8`).
- `0x23f553f`/`0x23f5544` copy byte `+0x74` of the incoming order to `rsp+0x17`. `verify.py`
  finds every disp8 `[rsp+0x17]` operand in the FDE: eight. Only `0x23f5544` stores. The others
  are `movzbl` loads, `xorb 0x17(%rsp),%dl` and two `cmpb $0` (`/7`). The FDE has no
  `lea` of `rsp+0..0x17`, no `lea (%rsp)` and no `mov %rsp,reg`, so no callee gets a pointer to
  that byte. `0x23f5534` (`je 0x23f556f`) is the branch that skips the store. It stores status 2
  at `rsp+0xb30` (`0x23f556f`). The remaining control flow comes from the listing and was not
  interpreted.
- The users pair at `rsp+0x140` is [incoming user `r13+0x60`, resting user `rbp+0xf8`]
  (`0x23f58f4..0x23f5923`). At `0x23f592a`/`0x23f592f`, side byte 0 keeps that order. Otherwise
  the pair becomes [`(%rdx)` resting, `(%rcx)` incoming] (`0x23f5931..0x23f5948`). The pair
  at `rsp+0x70` is context word 0 (`0x23f59ee`/`0x23f59f3`) for `0x22efec0`, called with
  `edx` 0 and 1 (`0x23f5aa0..0x23f5ac1`).
- `0x22efec0` selects `users[side]` with offset `side ? 0x14 : 0` (`0x22efee3..0x22efef3`)
  and stores it at record `+0xf8` (`0x22f01e6`), with record word 0 = 1 (`0x22f01ed`). So for
  side byte s, `users[s]` is the incoming order's user and `users[1 - s]` the resting one.
- Fill at `rsp+0x618`: word 0 is the side-0 record's word (`0x23f5ac6`, `0x23f5fea`). Word
  0 = 2 branches away (`0x23f5fd8`/`0x23f5fdc`). Other stores: `+0x260 = 0` (`0x23f622a`),
  `+0x268`/`+0x270` from exchange `+0x60`/`+0x68` (`0x23f6236..0x23f6246`) and
  **`+0x274` = the side byte** (`0x23f624d`/`0x23f6252`).

### Fills reach the event vector the processor reads (static)

`0x23ea310` calls the match loop `0x23ebea0` with output `rsp+0x158` (`0x23ea8f3`/`0x23ea90b`).
It loads the fill pointer and count from `rsp+0x160`/`+0x168` (`0x23eafcd`/`0x23eafd5`). It then
reaches the producer call `0x23eb023` through 13 instructions with no call. Those instructions
pass the stack argument `[rsp+0x6e0]` (frame `0x6a8` plus six pushes, `0x23ea31a`) as the
producer's (`0x23eb005`/`0x23eb00d`). The other arguments are:

- `rdi = r13`, the DEX: table `+0x7c8` plus index × 0x510, after the bound check against `+0x7d0`
  (`0x23eaf9b..0x23eafaf`);
- `rcx = rsp+0x2b0`, the byte `r12b` followed by 32 bytes from `rsp+0xf0`;
- `r8d = bpl` and `r9d = 0`. Wrapper `0x2c3cb80` passes `rsp+0x10`
as that argument (`0x2c3ccf8`/`0x2c3ccfd`, call `0x2c3cd21`). It then moves the 24-byte vector
to `rsp+0x30` (`0x2c3cd38..0x2c3cd47`) and calls `0x2419810` (`0x2c3cd5b`). The arguments are
`rdi = rsp+0x30`, `rsi = *[rsp+0x28] / 10,000` (magic `0x346dc5d63886594b`, shift 11, checked
for exact division) and `rdx = rbx`. The 10,000 quotient is the DEX index of HIP-3 asset
numbering (inference).

### Producers emit one tag-6 and two tag-8 events per fill (interpreted)

Fixtures: 0x278-byte fills with two side records (word 0 = 1, users at `+0xf8`/`+0x218`), the
asset word at `+0x248`, `+0x260 = 0` and marker bytes 0, 1 and 255. The 33 extra bytes are at
`rcx`. A 4-row asset table is at DEX `+0x150`/`+0x158`. The cases are two fills (`r9d = 0`),
three fills (`r9d = 0x44332211`) and no fills.

For every fill, both producers push exactly [tag 6, tag 8 side 0, tag 8 side 1] as 0x2b8-byte
events (`0x276d899`, `0x276db07`/`0x276dad3`, `0x276dd72`/`0x276dd3e`; `0x5b02c0b`, `0x5b02e96`).
Each tag-8 payload carries:

- the fill with marker `+0x274` and both users. The marker is staged from the clone at
  `0x276d6e8`/`0x276d8e2`/`0x276db50` through `rsp+0xd` and stored at `0x276da4b` and
  `0x276dcbc`.
- `+0x240`/`+0x248` swapped (`pshufd 0x4e` at `0x294b2e6`).
- `+0x278` = row `(asset % 10,000)` word `+0x20` of the DEX table, because `+0x260` is 0.
- `+0x280`/`+0x281` = `r9d` bytes 0/1 for side 0 and 2/3 for side 1.
- `+0x282` = the side.
- `+0x283..+0x2a3` = the 33 bytes.

No fills gives no events.

### Processors call the writer once per tag-8 event (interpreted)

`0x2419810` and `0x593a7a0` use exchange `+0x7c8`/`+0x7d0`/`+0x7d8`. `0x593b2f0` uses
`+0x1338`/`+0x1340`/`+0x1348`, the layout shifted by 0xb70. Each processor checks the DEX index
against the count. For each tag-8 event it makes one writer call through slot `0x64e5b40`
(`0x2419ee5`, `0x593ae60`, `0x593b9b0`) with these arguments:

- `rdi` = the DEX (table + index × 0x510);
- `rsi` = the rebuilt fill, with `+0x240`/`+0x248` back in fill order;
- `edx` = payload `+0x282` (`0x2419c2b`, `0x593abab`, `0x593b6fb`);
- `rcx` = the tracker.

Then it calls `0x64e5b48` (DEX, fill `+0x248`, the side's user) and `0x64e5b50` (DEX, side,
fill), and pushes one output event: tag 6 passes through and tag 8 becomes tag 1. A fill word 0
of 2 skips only the writer (`0x2419e15`, `0x2419e2f`, `0x2419e3b` to `0x2419fb5`). Over the
three producer→processor pairs, the 5 fills give 30 writer calls. Each fill gives two calls,
side 0 then side 1, with the fill's marker, users, asset word and the `+0x268`/`+0x270` words.

### Census

RELA: `0x64e5b40 → 0x44896f0`, `0x64e5b48 → 0x448a370`, `0x64e5b50 → 0x4487910`. A scan of
`.text` covered `call`/`jmp` through rip-relative memory and 64-bit rip-relative `mov`/`lea`.
It finds each of the three slots only in these three processors, at one site per processor.

### Controls

Each one-byte patch below fails at least one case, and each fails both non-empty cases:

- `0x276dd3e` side 1→0 and `0x5b02e96` side 1→0.
- `0x276db07` tag 8→7 and `0x276dd72` tag 8→7.
- `0x276da4b` marker store to `+0x275`.
- `0x276db50` marker staging from clone `+0x275`.
- Processor side reads `0x2419c2b`, `0x593abab` and `0x593b6fb` moved to payload `+0x281`.
- `0x2419e3b` `je`→`jne`.

The side-1 marker store `0x276dcbc` moved to `+0x275` is **masked**: the records are
identical. The side-0 store already left the same marker at `rsp+0x864` in the shared buffer.

## What this settles

For fills built by `0x23f5460`, the marker is the incoming order's side byte s, and
`users[s]` is the incoming order's user. The perp chain `0x23ea310 → 0x276d4d0 → 0x2419810`
and the twin pairs call the writer once for side 0 and once for side 1 of every fill. With the
writer's lane `(marker == side)`, consider side bytes 0 and 1. The incoming (taker) order's user
gets the amount in lane 1, and the resting (maker) order's user in lane 0. This holds for every
matched fill on this path. It turns the earlier name-based inference in
`src/node115-fees/src/selection.rs` ("lane 0 is the add-rate (maker) volume") into a byte-backed
observation for these fills. The writer credits lane 0 on both sides for marker 255. Here
the marker is a copy of order byte `+0x74`, whose value range is not established.

## Results and limitations

| Measure | Value |
| --- | --- |
| Static checks | 123 byte facts, 13 decoded instructions, 16 FDEs, 3 RELA slots, 8 side-byte operands, 9 slot references |
| Cases | 3 (2, 3 and 0 fills) × 3 producer→processor pairs; 30 writer calls |
| Interpreted instructions | `0x276d4d0` 453, `0x5b02270` 459, `0x2419810` 303, `0x593a7a0` 299, `0x593b2f0` 299 |
| Controls | 10 of 10 detected, 1 masked as described |
| `records.json` SHA-256 | `2ead53c9a29edd952dfd25295cd377ead8f65d152a889da409d08e65ec692698` |

No progress gate is requested. This is not a binary-equivalence claim. No Rust code changes.
`credited_lane` already encodes `(marker == side)`.

Unresolved:

- The match step was not interpreted. Its `+0x274` store is byte-checked, and the side-byte
  slot census is exhaustive for disp8 operands. The path that reaches `0x23f6252` is read from
  the listing.
- The other callers of the two producers (`0x2bdef61`, `0x2beea24`, `0x2bf38ca`, `0x2bf545e`,
  `0x2bf938d`, `0x2c31135`, `0x2c4101c` and 16 for `0x5b02270`) may pass fills with other
  markers. Which of them reach `0x593a7a0`/`0x593b2f0`, and with which fills, is not shown.
- The meaning of the `r9d` bytes at payload `+0x280`/`+0x281`, the extra 33 bytes and the
  tag-1 output event is not known.
- Spot: producers `0x22f09c0`, `0x22f14e0`, `0x5b018a0` and `0x5b03040` push 0x2c8-byte events
  with the side at payload `+0x292` and the marker at `+0x284`. A stack-store pattern scan found
  them. That scan is an exploration lead, not re-derived here. The spot processor `0x241a3c0` and
  the writer of spot fill `+0x284` are the next question.
