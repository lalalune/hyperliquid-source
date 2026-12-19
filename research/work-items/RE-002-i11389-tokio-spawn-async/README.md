# RE-002 #11389: tokio Core::poll and bind_new_task rows reproduced with coroutine (no-niche) future stand-ins

- Component ID: `foundation`, dependency `vendored-crates` (tokio 1.53.1 generic task code, one copy per spawned future type)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: project-authored harness (MIT) in `harness/`; tokio 1.53.1 with features `["full"]`, tikv-jemallocator 0.6.0 and the same offline-registry lockfile as `RE-002-i11389-tokio-spawn-family` (only the package name differs); rustc 1.95.0 (59807616e 2026-04-14)
- Claim status: observation (byte comparison of complete FDEs against independently compiled bodies) plus stated inferences and unknowns
- Scope: the partial `Core<T, S>::poll` rows 0x15fe220 (278 B) and 0x15fe340 (284 B) of `RE-002-i3929-harness-same-extent-census`, which the 2026-12-19 issue status parked as "future type unknown", and two unregistered complete FDEs 0x1601430 and 0x16023f0 (665 B each). Excluded: the `spawn` rows of 537, 600, 663 and 511 B (negative result below).

## Question

The spawn rows still partial after `RE-002-i11389-tokio-spawn-family` keep the spawn closure with the task id reference first and the future at +0x10, so the #115 future has no niche. Which future shape gives that layout, and what else in tokio's per-future code does it reproduce?

## Method

1. Probe (development, not committed): `size_of::<Option<async block>>()` is 8 bytes larger than the async block itself (rustc 1.95.0), so a coroutine exposes no niche, unlike the `Vec` niche of the earlier `G<N>` stand-in.
2. The harness spawns `h::<N>(A, D, [u64; N])`, an `async move` block that moves `A` (two-variant enum with out-of-line drop, so `Option<A>` uses tag 2) and `D` (out-of-line drop) into locals and awaits once: 8N + 0x38 bytes, align 8. N = 3, 8, 12, 17, 22, 74 give futures of 0x50, 0x78, 0x98, 0xc0, 0xe8, 0x288 bytes, the sizes read from the #115 spawn rows' memcpy lengths and inline copies.
3. `build.py --build --match` (same code as the spawn-family packet; release, opt-level 3, overflow checks, ThinLTO, 8 codegen units, `-C save-temps`) extracts the 234 tokio bodies of the post-ThinLTO harness objects and compares every registered #115 window and every unregistered complete `.text` FDE of a compiled length. Replacement and new-window rules, relocation destination checks and the one-address-per-callee rule are those of the spawn-family README.

## Result

| Window | Bytes | Raw-equal | Function | Status | Non-relocation differences of the replaced candidate |
| --- | ---: | ---: | --- | --- | ---: |
| 0x15fe220 | 278 | 225 | `Core<T, S>::poll`, frame 0xc8 | replaces `node115-i3929-hse-15fe220` | 2 |
| 0x15fe340 | 284 | 231 | `Core<T, S>::poll`, frame 0x298 | replaces `node115-i3929-hse-15fe340` | 4 |
| 0x1601430 | 665 | 613 | `multi_thread::Handle::bind_new_task`, future 0x50 copied inline | new | - |
| 0x16023f0 | 665 | 613 | `multi_thread::Handle::bind_new_task`, future 0x50 copied inline | new | - |

4 windows, 1,892 bytes, all relocation-qualified, 1,682 raw-equal; 52 relocation fields; 0 destination rejections; 0 callee conflicts. Two clean rebuilds give the same `bodies.bin` ([offline.log](offline.log)).

Corroboration from the destinations (census.json) and call sites in #115:
- Both `Core::poll` rows test the Stage tag as a separate u32 (`cmpl $0x0, 0x10(%rdi)`, Running = 0) before the future at Core+0x18, enter `TaskIdGuard` through `CONTEXT` (relaxed TLS offset -0x1130), call `Core::set_stage` (0x16000a0, 0x15ff780: registered tokio windows of that name) with `Stage::Consumed` (tag 2) and leave through `<TaskIdGuard as Drop>::drop` 0x5cf6e20. The replaced candidates differed in exactly that tag test (2 and 4 bytes). Their callers are tokio `Harness::poll` windows (0x14795f0, 0x1480fa0) and two registered foundation windows (0x1479a20, 0x147c6b0).
- Both `bind_new_task` windows call `OwnedTasks::bind_inner` 0x1600830, `context::with_scheduler` 0x5cf3a10, `<Task<S> as Drop>::drop` 0x150d9f0, `_rjem_mallocx` through its GOT slot and a `drop_in_place::<Cell<F, S>>` window (0x15f3420, 0x15f32b0), and load different task vtables (PC32 at +148: 0x6402d20 against 0x6402410). 0x16023f0 is called from the 511-byte spawn row 0x15c94a0, whose future is 0x50 bytes; 0x1601430 is called from the unregistered FDE 0x15c9d40..0x15ca0a8 (872 B).

Controls (`verify.py`): 6 rejections of other compiled bodies of the same length; 12 one-byte mutations (first, middle, last non-relocation byte of each matched body) rejected; both replaced candidates are still not relocation-qualified with the recorded difference counts.

## Inferences

- The #115 futures behind these rows have no niche, as a compiler-generated coroutine (`async` block or `async fn`) has, and an output of `()` (the poll result is tested as one byte, `testb %al, %al`). The stand-ins are layout-equivalent representatives, not the original futures; the future poll functions (0x15ec360, 0x15ed290) count as relocation fields only.
- The frames (0xc8 and 0x298, raw-equal with the compiled bodies of `h::<17>` and `h::<74>`, whose Stage is the future plus an 8-byte tag) fix the two `Core::poll` futures at 0xc0 and 0x288 bytes, the sizes also read from the spawn rows 0x15c98c0 (0xc0) and 0x15ca0b0/0x15caed0 (0x288).

## Unknowns and limitations (negative result kept)

- The 537-byte spawn rows (0x15c96a0, 0x15c98c0, 0x15ca0b0, 0x15ca570, 0x15caed0) stay partial. With `h::<N>` the closure layout now agrees (id reference at +0, meta reference at +8, future at +0x10; closure drop out of line at all three sites), but the compiled bodies are 522 bytes: #115 keeps the closure's future address in `%r15` across the TLS calls and reuses it as the second memcpy source (five callee-saved pushes, frame 0xa60), while rustc 1.95.0 rematerialises it with `leaq` (four pushes, frame 0xa68). In the 0x288 pair (0x15ca0b0 against the compiled 0x288 body) the other instructions agree up to that register renaming and the 8-byte stack shift. Codegen units 4 and 16, and spawning from inside `block_on` with a two-await future, did not produce the #115 register assignment (spawn 749/901/930 B at 4 units; 522/538/673 B in the second variant).
- The 663-byte (0x78 future copied inline) and 511-byte (0x50) spawn rows compile to 673 and 679 bytes here; the 600-byte row has a future with a niche (`and $-2; cmp $4` tag test). Not compared further.
- 0x15c9d40 (872 B, calls 0x1601430) is not identified.
- Exception tables are not compared. No gate is requested.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-002-i11389-tokio-spawn-async/build.py --build --match   # rustc 1.95.0, offline registry
python3 research/work-items/RE-002-i11389-tokio-spawn-async/verify.py                  # committed files + pinned binary only
```

`--build` writes to `work/i11389-tsasync-target`. Raw output: [offline.log](offline.log).
