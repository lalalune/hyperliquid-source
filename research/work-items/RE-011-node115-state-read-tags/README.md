# RE-011: Execute the node #115 state reads 0x3d48970/0x3d48700 and bound their result tags to 0, 1 and 2

- Component ID: `evm` (HyperEVM execution, issue #3918, task RE-011).
- Target release and full SHA-256: node #115, `artifacts/node/115/hl-node`,
  105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Coordinates are ELF virtual addresses; window ends are exclusive.
- Source commit / reference commit: origin/main
  `7e0f0b34f89f9c2dbe76fa86128f849c679396e5`. No upstream source was used.
- Claim status: **observation** for every address, instruction, relocation,
  jump-table entry and scan result below (re-derived by `verify.py`).
  **Reconstruction compared with executed #115 code** (interpreted by
  `tools/x86_115.py` with stubbed leaf callees) for the two reads, their
  decoders and the two folding reads. **Inference** for the leaf names
  (key builder, backend get, codec, hex encoder, formatter), which follow
  from call structure only; nothing below depends on them.
- Scope included: account read `0x3d48970..0x3d48ae2`, storage read
  `0x3d48700..0x3d4882d`, account decoder `0x3d48330..0x3d484e5`, storage
  decoder `0x3d48180..0x3d48321` (all real code), and the consumers
  `0x43c8f80..0x43c90c5` and `0x43c89a0..0x43c8b17` (real code), plus the
  three call sites of loader `0x433bcf0`. Excluded: the leaf callees
  (backend `0x3d5e960`, codecs `0x3262b90`/`0x3151e90`, key builders, hex,
  formatter, error-kind drop, deallocator); which backend states produce an
  error string or an absent value; other callers of the two reads.

## Prior work and what is new

`RE-011-storage-read-115` maps the storage wrapper's absent, decoded and
error results but states that its "cleanup-to-zero branches do not establish
when the account boundary can return each tag". `RE-011-balance-read-115`
lists the tags at its caller boundary and says these labels "do not establish
when the backend produces them". `RE-001-node115-storage-value-decode` shows
`0x3d48180`'s success tag 0 and its caller's increment. `RE-011-storage-cache-load-115`
and `RE-011-node115-sstore-journaled-db` read the consumers' predicates
statically and left raw tags above 2 open. The last packet's crate doc said
those predicates disagree on such tags.

New here:

- Both reads write only tags 0, 1 and 2.
- An error carries only sub-tag 3 or 4.
- Both facts hold for every leaf result, including words outside the leaves'
  own domains.
- So the consumers' predicates agree on every reachable tag, and their
  boxed-drop arms for sub-tag 2 are unreachable from these reads.

## Reproduce

From the repository root (Linux x86-64, Python 3.12.3, Capstone 5.0.7,
cargo 1.95.0; the node is never executed):

    python3 research/work-items/RE-011-node115-state-read-tags/verify.py            # ~12 s
    python3 research/work-items/RE-011-node115-state-read-tags/emulate.py --check   # ~7 s
    (cd src/node115-sstore-journaled && cargo +1.95.0 test --offline --locked && cargo +1.95.0 test --offline --locked --release)
    python3 research/work-items/RE-011-node115-state-read-tags/mutation_controls.py --check   # ~3 min
    sha256sum -c research/work-items/RE-011-node115-state-read-tags/MANIFEST.sha256

`emulate.py` without `--check` rewrites
`src/node115-sstore-journaled/tests/emulated-state-reads.txt` (1,216 lines,
SHA-256 `c2af1c900f03e0d17ba2a4a04c23126aab6c05111aa2be8c9a42308977d39f80`)
deterministically. `mutation_controls.py` builds copies under `work/` only.

## Evidence

Result layout (`rdi`, kept in `rbx`): tag word `+0x00`; found: payload from
`+0x08` (account 0x48 bytes, storage 32 bytes); error: sub-tag `+0x08`, message
string `+0x10` (capacity, pointer, length).

| Read | Absent | Found | Backend error | Decode error |
| --- | --- | --- | --- | --- |
| account `0x3d48970` | first word `i64::MIN` (`neg`/`jno`, `0x3d489ef`), second word's low dword not 1 (`0x3d489f1`): `[rbx] = 0` (`0x3d48a69`) | decoder tag's low dword not 1 (`0x3d48a2f`): `eax = 1` (`0x3d48a98`), store `0x3d48a9d` | any other first word: `[rbx+8] = 3` (`0x3d48a50`), `[rbx] = 2` (`0x3d48a60`) | `eax = 2` (`0x3d48a44`), store `0x3d48a9d`, sub-tag copied from the decoder through `lea rax, [rbx+8]` (`0x3d48a2b`) |
| storage `0x3d48700` | `[rbx] = 0` (`0x3d487f2`), tests `0x3d4877c`, `0x3d4877e` | decoder tag + 1 (`0x3d487ad`, `inc` `0x3d487c3`, store `0x3d487c6`) | `[rbx+8] = 3` (`0x3d487d9`), `[rbx] = 2` (`0x3d487e9`) | decoder tag 1 + 1, sub-tag copied (`0x3d487bf`) |

The decoders store their tag once (`0x3d4849e`, `0x3d482da`), from
`xor eax, eax` (`0x3d48476`, `0x3d482b2`) or `mov eax, 1` (`0x3d48499`,
`0x3d482d5`), with sub-tag 4 on the error path (`0x3d48491`, `0x3d482cd`).

The error-kind byte is dispatched through jump tables `0x7bc9d0` (account) and
`0x7bc9b4` (storage), seven entries each:

- Kinds 0 and 1 call `0x3d57fc0` on the payload.
- Kinds 2, 3 and 4 do nothing.
- Kinds 5 and 6 free the payload's string when its capacity is nonzero.
- Kinds above 6 do nothing.

The message is formatted by `0x141e3a0` (GOT `0x64df6e8`) from template
`0x4304a5` (`c0 02 ": " c0 00`), using the error (Display `0x5c3ee30`, GOT
`0x64e0a40`) and the hex of the value bytes (`0x4303530`, Display
`0x3d39fd0`). Other GOT slots: value bytes `0x5d35050` (`0x64e61b0`), release
`0x5d35010` (`0x64e61b8`), deallocator `0x635de30` (`0x64df4a0`), and the
landing-pad abort `0x1680cab` (`0x64df4c0`).

The scan in `verify.py` decodes each of the four functions completely. In
each one:

- Every store overlapping `[rbx, rbx+8)` is one of the stores listed above.
- `rbx` is written only by `mov rbx, rdi`, the epilogue `pop rbx` and the
  landing pads' `mov rbx, rax`.
- `rbx` is otherwise read only by `push rbx`, the return copy
  `mov rax, rbx` and the landing pads.
- The one alias, `lea rax, [rbx+8]`, is followed until the tag store only by
  stores at `rax+0` and above, with `rax` redefined only by the two tag
  immediates.

The consumers call only these reads: fold `0x43c89d4`/`0x43c8a5e`, basic
`0x43c8fa8`, and loader B `0x433bfd7`, `0x433c075`, `0x433c105`.

## Implementation and comparison

`src/node115-sstore-journaled/lib.rs` (MIT): the `Read<T>` doc now states the
domain (the projection to absent, found and failed is complete) in place of
the open disagreement. No code changed. `tests/state_reads.rs` replays every
vector:

- **Single-read runs.** The executed tag, sub-tag and payload must match the
  script's class. Absent is tag 0. Decoded value i is tag 1 with value i. A
  backend error is tag 2 with sub-tag 3, and a decode error is tag 2 with
  sub-tag 4; in both the message string is passed through.
- **Basic and fold runs.** `state_basic` and `state_storage` run over a
  scripted `StateReader`. Each must return the executed result and make the
  same reads in order. A message string with nonzero capacity must be freed
  right after its read.
- **Domain.** The observed (read, tag, sub-tag) set must equal
  {0, 1, (2, 3), (2, 4)} for both reads.

## Executed-code validation

**Stubs.** Every stub checks its arguments:

- Receivers are database `+0x20` and `+0x1230`, reaching backend objects
  through `+0x18` and `+0x40`.
- The address, and the slot key followed by the address, reach the key
  builders.
- The key view gets the key vector, a following empty vector, and flag 2.
- The backend gets the view.
- Value bytes and release get the returned handle, and the length slot is
  zeroed before the value-bytes call.
- The codec reader is the slice twice, then flags 1, 0x20 and 0. The codec
  flag is 0 for account and 1 for storage.
- The formatter gets the template, the error, the hex string and both
  Display functions.
- The kind drop gets the payload.

Each read's sequence of leaf calls, including which buffers are freed with
which capacity, must equal the sequence implied by its script.

**Scripted leaf results.** Per read there are 76 scripts:

- Backend errors with first word 0, 0x18, 2^63-1, 2^63+1 and 2^64-1.
- Absent values with second word 0, 2, 0xffffffff, 2^32 and 2^33+2.
- Present values with second word 1, 0xffffffff00000001 and 2^32+1, each
  decoded (codec tag words 0, 2, 0xffffffff00000000, 2^63-2) or failed.
  Failures use codec tag words 1 and 0xa5a5a5a500000001, with every kind byte
  0..=7 and 0xff.
- Value lengths 0, 0x21, 0x48 and 0x100, with zero and nonzero string and
  payload capacities.

**Runs.** 152 single reads, 76 basic and 976 fold runs: every storage script
after each of the 12 decoded accounts, and one storage script after each other
account script. That is 289,927 instructions in total.

**Results.**

- Tags observed: account and storage reads each gave tag 0 ×5, 1 ×12,
  (2, 3) ×5 and (2, 4) ×54.
- Error strings: 435 runs free one, always with its capacity; a zero-capacity
  string is never freed.
- The boxed drop is never called.

**Instructions executed:**

| Function | Executed | Not executed |
| --- | --- | --- |
| `0x3d48970` | 79/89 | landing pads |
| `0x3d48700` | 64/74 | landing pads |
| `0x3d48330` | 90/104 | landing pads |
| `0x3d48180` | 84/98 | landing pads |
| `0x43c89a0` | 90/96 | the two boxed-drop arms |
| `0x43c8f80` | 65/68 | the boxed-drop arm |

`verify.py` requires exactly these unexecuted sets.

**Code-byte controls (14, in `emulate.py`).** Each one changes the vectors and
fails the unchanged crate, through the new test only. The generator rejects
none of them.

- Tag 3 written for an absent account, backend error, decode error or found
  account.
- Absent storage written as tag 3.
- Sub-tag 1 in place of 3 or 4.
- The account read's decoder test inverted.
- The account decoder returning tag 0 on error.
- The storage increment removed.
- The storage decoder returning tag 2.
- Basic accepting only low dword 3.
- Fold testing storage tag bit 1.

## Results and limitations

**`verify.py`:**

- FDEs 6/6, leaf FDEs 14/14, relocations 6/6.
- 72/72 instructions, 14/14 jump-table entries.
- 4/4 scans.
- 95/95 corruption controls rejected (one flipped byte per fact, 7 injected
  stores, writes or copies of `rbx`, and one store below the alias).
- Vectors regenerated identically; 14/14 code-byte controls change them; the
  unexecuted sets are as stated.

**Rust:**

- 1,204/1,204 executed runs match on the first run, in debug and release.
- The crate passes 19/19 tests.

**`mutations.json`:**

- 4/4 rule mutations fail the crate: fold reading storage after an account
  error or an absent account, and basic returning the not-existing account
  for an error or an absent account.
- 14/14 code-byte controls fail it.

**Limitations:**

- The leaves are models. Which backend states yield an error string or an
  absent value, and which codec error kinds occur, are not established.
  Neither changes the domain, because the tag word's stores are constants or
  constant-derived.
- The landing pads (unwinding) are not executed.
- Other callers of `0x3d48970` and `0x3d48700` are not examined.
- No component gate is requested.

Next question: which other #115 functions call `0x3d48970` and `0x3d48700`
(beyond `0x43c89a0`, `0x43c8f80` and `0x433bcf0`), and do their predicates
agree on tags 0, 1 and 2 with sub-tags 3 and 4?
