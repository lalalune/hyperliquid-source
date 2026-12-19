# RE-001 #3914: named-agent erase 0x3be79a0 executed end to end on #115 bytes, checked against `erase_decoded`

- Component ID: l1-shared (issue #3914: "Agent behavior vectors", erase `0x3be79a0`). The Rust model is
  `erase_decoded` in `src/node115-agent-erase-state/tracker.rs` with `remove_named` and `Moment::after_six_seconds`
  in `lib.rs`.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `697fc96b55`.
- Claim status: observation for the executed results (status word, state after the erase, table and tree
  invariants, live allocations). The map roles are inference carried over from RE-001-node115-agent-erase-source
  and RE-001-i3914-l1-shared-agent-sweep-exec. No gate change, no window registered. This is behaviour evidence
  only; the byte identity of `0x3be79a0` stays open.
- Scope included: `0x3be79a0` (FDE `0x3be79a0..0x3be7e79`, 1,241 B) and every function it reaches by direct call or
  through a RELATIVE GOT slot (25 FDEs, slot list in records.json), executed together. These include the named-map
  lookup `0x3ee6c20` and insert `0x3ec6620` with table and entry growth, the chrono functions behind the six-second
  deadline, the BTreeSet insert `0x3900d60`, the pending-map insert `0x3eca790` with growth and the drop of the
  replaced set `0x392ffe0`. Excluded: the callers (the named zero-key path after `0x2c75ac7`), the landing pads and
  `_Unwind_Resume`, and the allocator and libc (hooked: malloc, sdallocx, realloc, memcpy, memmove, memset,
  memcmp/bcmp slot `0x64df9f8`, panic slots).

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
P=research/work-items/RE-001-i3914-l1-shared-agent-erase-exec
python3 -B $P/verify.py > work/erase.log; cmp work/erase.log $P/offline.log   # about 3 s
(cd src/node115-agent-erase-state && cargo +1.95.0 test --offline --locked --features tracker --test erase_115)
bash $P/rust_mutants.sh                                                       # caught 7 of 7
(cd $P && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates records.json and `src/node115-agent-erase-state/tests/erase_vectors.tsv`. Without it, both are
checked for drift.

## Evidence

Arguments, read from the prologue `0x3be79b1..0x3be79ca`: RDI = 2-byte status out, RSI = tracker, RDX = owner
(20 B), RCX = time (12 B), R8/R9 = name pointer and length. The erase uses two tracker maps, with the layouts of the
sweep packet: named at `+0x48` (entry 0x38 B: `Vec<ExtraAgent>`, hash +0x18, owner +0x20; hasher at tracker
`+0x80/+0x88`) and pending at `+0x120` (entry 0x38 B: hash, `BTreeSet<([u8; 20], time)>` at +8, owner +0x20; hasher
at `+0x158/+0x160`). Every other tracker byte was filled with `0x5A` and is unchanged after each run.

Observed flow:

1. The owner is hashed (`0x4717440`) and looked up (`0x3ee6c20`). On a miss, `0x3ec6620` appends the owner with an
   empty `Vec` (cap 0, pointer 8, len 0), growing the entries and the table when needed. The new entry stays even
   when no name matches.
2. Rows are scanned in order. A row matches when its name length equals R9 (`0x3be7b30`) and `bcmp` returns 0
   (`0x3be7b4c`). The empty name matches an empty row name. Only the first match is taken. The tail is shifted with
   `memmove` and the length decremented, so the remaining order is kept. An owner left with no rows keeps its entry.
   No match writes status `0x5c` and leaves pending unchanged.
3. On a match, the agent at row `+0x24` is paired with the time plus 6.0 s (literal at `0x458e08`; leap second
   consumed, date carry, 12-byte maximum at `0x4679d0` on overflow) and inserted into a fresh set. The owner's
   pending entry is then replaced by that one-element set (`0x3eca790`); an absent owner is appended. A replaced set
   is dropped (`0x392ffe0`), all of its nodes freed. The removed row's name buffer is freed. Status `0x1a2`.
   The row's own valid_until is not read: expired rows are erased like any other.

Vectors: 620 cases (20 written by hand, 600 seeded, `random.Random(39140007)`). They cover:

- 226 hits, 394 misses; 235 misses that created the owner entry
- 40 hits with a duplicated name, 57 hits on the empty name, 77 hits that left the owner with no rows,
  69 hits on rows whose valid_until is already past
- 131 pending sets replaced, 95 pending owners appended, 118 old-set nodes freed
- 136 named-table and 101 pending-table growths
- deadlines: 77 cross midnight, 62 start in a leap second, 13 take the maximum fallback

After each run verify.py checks the table invariants of both maps (control bytes, mirrored bytes, growth_left,
every entry indexed, stored hashes), the tree parent links, that the input owner, name and time are untouched, and
that the live allocations are exactly the reachable ones (no leak, no early free, frees with their sizes).

Executed 2,098 of 3,715 instructions over 25 functions; `0x3be79a0` itself 240 of 263 (the rest are panic and
unwind paths). Six reached functions never ran: the panic helper `0x1681dc0`, the in-place rehash helpers
`0x3ddc8b0`, `0x3ddcee0`, `0x3ddd970`, the entries `grow_one` `0x43bbe90` and the float rounding helper
`0x63efe40`. See offline.log for the per-function counts.

## Implementation and comparison

Every result equals an independent Python model, the README reading above.
`src/node115-agent-erase-state/tests/erase_115.rs` replays all 620 #115 results through `erase_decoded` and compares
the status, the named map (order, names, valid_until), the pending list (order and sets), and that the other maps
stay empty. All agree; no Rust change was needed.

Controls:

- 9 alternative readings are contradicted by the target: no entry on a miss (235 cases), last match (40),
  all matches (40), swap_remove (76), empty owner dropped (77), pending set extended (104), nothing scheduled (226),
  deadline equal to the time (223), statuses swapped (620).
- 6 one-byte target mutants are each killed: empty-list test `0x3be7af8`, name length compare `0x3be7b35`,
  bcmp result `0x3be7b4c`, deadline nanosecond scale `0x3be7c14`, the agent copy offset `0x3be7d3a` (row +0x20
  instead of +0x24), and the old-set drop test `0x3be7dde`.
- `rust_mutants.sh`: 7 edits of `erase_decoded`, `remove_named` and `after_six_seconds` all fail `erase_115`.

## Results and limitations

- With RE-001-i3914-l1-shared-pending-expiry-exec and RE-001-i3914-l1-shared-agent-sweep-exec, erase, expiry and the
  maintenance sweep now run on #115 bytes, and the Rust models agree. The approval writes `0x3be8990`/`0x3be7200`
  are not executed yet.
- Inputs are well-formed maps with unique keys and ASCII names. Allocation failure, panics and a name capacity of
  `isize::MIN` (the `jo` at `0x3be7bae`) are not exercised. The callers' pending-owner check (`clear_named`) is not
  executed here.
- Next: execute the primary approval `0x3be8990` the same way, then the named approval `0x3be7200`.
