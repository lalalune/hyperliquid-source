# RE-011: Execute the node #115 code read 0x3d48830: it writes tags 3, 4 and 5 only, and its seven calls share one decision

- Component ID: `evm` (HyperEVM execution, issue #3918, task RE-011).
- Target release and full SHA-256: node #115, `artifacts/node/115/hl-node`,
  105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Coordinates are ELF virtual addresses; window ends are exclusive.
- Source commit / reference commit: origin/main
  `2974bcce7ce69f63ca50ae3ec35927bdc89f8dd5`. No upstream source was used.
- Claim status: **observation** for every address, instruction, relocation,
  constant, jump-table entry, scan result, census record and call-site
  decision below (re-derived by `verify.py`). **Reconstruction compared with
  executed #115 code** (interpreted by `tools/x86_115.py` with stubbed leaf
  callees) for the read `0x3d48830`, its decoder `0x3d484f0`, the adapter
  `0x43c8ec0` and the preparations `0x433c5d0` / `0x433c700`. **Inference**
  for the leaf names (key builder, backend get, codec, hex encoder,
  formatter), for "code reader" as the name of database `+0x928`, and for
  the reading of tag 5 as the niche of an error enum with variants 0 to 4;
  nothing below depends on them.
- Scope included: read `0x3d48830..0x3d48969`, decoder
  `0x3d484f0..0x3d48679`, adapter `0x43c8ec0..0x43c8f71` (reached only through
  GOT `0x64e6458`), preparations `0x433c5d0..0x433c6f3` and
  `0x433c700..0x433c823` (all real code); every reference to the read, the
  adapter and its GOT slot; the first decision on the result at every call of
  the read. Excluded: the leaf callees; the rest of the calling functions
  `0x2a4c480`, `0x3c28a90`, `0x434d2c0` and of the seven functions that call
  the adapter; the decoder's other caller `0x3d4b675` (in
  `0x3d4b410..0x3d4bb8e`); what the default code static holds (its
  initializer `0x435059c` is stubbed); which backend states give each result.

## Question and answer

Is `0x3d48830` a third state read with the tag domain of the account and
storage reads? `eth_getCode`'s callback `0x2a4c480` calls it with the
account's code hash or the empty-code hash at `0x4585a0`
(`RE-011-node115-state-read-callers`).

- **A third read of the same state database: yes.** Its receiver is database
  `+0x928` (adapter `lea rax, [rdi + 0x928]` at `0x43c8ec5`; preparations
  `mov eax, 0x928` / `add rax, qword ptr [rsi]` at `0x433c637` / `0x433c63c`
  and `0x433c767` / `0x433c76c`). The account reader is `+0x20` (`0x43c8f8b`,
  `0x43c89ba`) and the storage reader `+0x1230` (`0x43c8a26`). It shares
  the other reads' machinery: the backend get `0x3d5e960` on
  `[[receiver + 0x18] + 0x40]`, value bytes and release (GOT `0x64e61b0`,
  `0x64e61b8`), the formatter `0x141e3a0` with template `0x4304a5`, and a
  seven-entry error-kind table (`0x7bc9ec`). That table has the same
  per-kind arms as the account and storage decoders' tables `0x7bc9d0` /
  `0x7bc9b4`.
- **The same tag domain: no.** It writes tags 3, 4 and 5 and never 0, 1 or
  2. The account and storage reads write outer tags 0, 1 and 2, with error
  sub-tag 3 (backend message) or 4 (decode message) at `+8`
  (`RE-011-node115-state-read-tags`). The code read stores that error
  inline: tag 3 or 4 at `+0` and the message string (capacity, pointer,
  length) at `+8`. Success is tag 5 with the code pointer at `+8`, which is
  null when the backend has no value or the codec yields a null object.
- **Its consumers.** There are seven direct calls in six functions and no
  other reference. All seven apply one decision to the result:
  1. Full-word tag compare with 5.
  2. Tag 5: test word `+8` (found or absent).
  3. Any other tag: a low dword below 2 drops nothing.
  4. A low dword of 2 makes an indirect call through the object at word `+8`
     (boxed drop).
  5. Anything else frees the message through GOT `0x64df4a0` when its
     capacity is nonzero.

  The tag 0, 1 and 2 arms are therefore unreachable from this read.

## Prior work and what is new

- `RE-009-node115-contract-point-value` describes `0x3d48830` statically:
  key through `0x3d47ec0`, handle at owner `+0x40`, decoder `0x3d484f0`, and
  tag 5 with null for a miss.
- `RE-011-code-object-prep-115` evaluates `0x433c700` with the read stubbed
  as a tagged lookup. It establishes the consumer predicates (including
  off-domain tags), the Keccak-256("") shortcut and the default Arc behind
  GOT `0x64e6c78`, and it names the loader behind GOT `0x64e6458`.
- `RE-011-i3922-lock-scoped-rpc-handlers` maps `eth_getCode`'s callback.
- `RE-011-node115-state-read-callers` lists the read among that callback's
  callees.

New here:

- The producer side: the read and its decoder were executed over every
  scripted leaf result, and the tag word was scanned statically.
- The full census of the read, the adapter and the GOT slot.
- One decision structure at every direct call.
- `0x433c5d0` as a byte-layout twin of `0x433c700`.
- A Rust model in the lane crate: `CodeReader`, `code_by_hash` and
  `prepare_code`.

## Reproduce

From the repository root (Linux x86-64, Python 3.12.3, Capstone 5.0.7,
cargo 1.95.0; the node is never executed):

    python3 research/work-items/RE-011-node115-code-read-tags/verify.py            # ~10 s
    python3 research/work-items/RE-011-node115-code-read-tags/emulate.py --check   # ~4 s
    (cd research/work-items/RE-011-node115-code-read-tags/crosscheck && cargo +1.95.0 test --offline --locked && cargo +1.95.0 test --offline --locked --release)
    (cd src/node115-sstore-journaled && cargo +1.95.0 test --offline --locked)
    python3 research/work-items/RE-011-node115-code-read-tags/mutation_controls.py --check   # ~10 s
    sha256sum -c research/work-items/RE-011-node115-code-read-tags/MANIFEST.sha256

`verify.py --write` rewrites `records.json`. `emulate.py` without `--check`
rewrites `crosscheck/tests/emulated-code-reads.txt` (714 lines, SHA-256
`6458bff2953d2ffbc545a6cd127ae348d3ed8797dc40a33881fd5e011b8b822c`)
deterministically. `mutation_controls.py` builds copies under `work/` only.

## Evidence

**Result layout** (`rdi`, kept in `rbx` from `0x3d48839`):

| Result | Path in `0x3d48830` | Stores |
| --- | --- | --- |
| backend error | first backend word not `i64::MIN` (`neg rcx` / `jno` at `0x3d488a9` / `0x3d488ac`) | tag 3 (`0x3d488fa`), capacity `+8` (`0x3d48901`), pointer and length `+0x10` (`0x3d48905`); no release |
| absent | low dword of the second word not 1 (`0x3d488ae`) | `+8` = 0 (`0x3d4890b`), tag 5 (`0x3d48913`); no release |
| decoded | value bytes (GOT `0x64e61b0`), decoder `0x3d484f0`, decoder tag's low dword 5 (`0x3d488dd`) | `+8` = object (`0x3d488e8`), tag 5 (`0x3d488ec`); release (GOT `0x64e61b8`, `0x3d4892f`) |
| decode error | decoder tag's low dword not 5 | the decoder's 32 bytes copied (`0x3d48925`, tag word at `0x3d48929`); release |

**Decoder `0x3d484f0`.** It calls the codec `0x3916520` on a reader holding
the value slice twice, with flags 1, 0x20 and 0. Codec tag byte 9
(`0x3d4853b`) is success: the object at codec `+8` goes to `+8`
(`0x3d48547`) and `eax = 5` (`0x3d4854b`).

Any other tag byte is an error:

- The hex of the value bytes (`0x4303530`) and the codec error are
  formatted by `0x141e3a0` (GOT `0x64df6e8`). The template is `0x4304a5`
  (`c0 02 ": " c0 00`); the Display functions are `0x5c3ee30` (GOT
  `0x64e0a40`) and `0x3d39fd0`.
- The message goes to `+8` (`0x3d485ec`). The hex string is freed when its
  capacity is nonzero.
- The kind byte is dispatched through table `0x7bc9ec`. Kinds 0 and 1 call
  `0x3d57fc0`. Kinds 2 to 4 do nothing. Kinds 5 and 6 free the payload
  string when its capacity is nonzero. Kinds above 6 do nothing.
- `eax = 4` (`0x3d4862d`).

The tag is stored once, `mov qword ptr [rbx], rax` (`0x3d48632`).

**Scan** (`verify.py`, every instruction of both FDEs):

- The only stores overlapping `[rbx, rbx+8)` are `0x3d488ec`, `0x3d488fa`,
  `0x3d48913` and `0x3d48929` in the read, and `0x3d48632` in the decoder.
- `rbx` is written only by `mov rbx, rdi` (`0x3d48839`, `0x3d48504`), the
  epilogue `pop rbx` (`0x3d4893c`, `0x3d4863c`) and the landing pads'
  `mov rbx, rax` (`0x3d48942`, `0x3d48956`, `0x3d48644`, `0x3d48660`).
- Capstone 5.0.7 reports the memory operand of
  `movups xmmword ptr [rbx], xmm0` as *read*. The scan therefore takes the
  first operand of every `mov`-family instruction as written.
- Two scan controls inject such a store (`0f1103`) and must be rejected.

**Adapter `0x43c8ec0`.** Its only reference is the RELATIVE relocation at
GOT `0x64e6458`; no rel32 field resolves to it. It reads code from
`rdi + 0x928` with the hash in `rsi` (`0x43c8ee8`), then:

- Tag 5 with a nonzero pointer (`cmp rax, 5` at `0x43c8ef1`, `test rax, rax`
  at `0x43c8efc`) returns that pointer without a count change.
- An error is first dropped, using the call-site decision below.
- Absent code and every error then return a new reference
  (`lock inc qword ptr [rax]`, `0x43c8f38`; `jle` to `ud2`) to the default
  code static `0x64fdfc0` (GOT `0x64e6c78`, `0x43c8f27`).
- When the static's state dword at `+8` is nonzero, its initializer
  `0x435059c` runs first (`0x43c8f61`).

**Preparations `0x433c5d0` / `0x433c700`.** These are twins with the same
291-byte layout.

- An account with a nonzero code field `+0x70` (`0x433c5d7` / `0x433c707`)
  returns at once.
- A code hash (`+0x48..+0x68`) equal to keccak256("") takes the default
  without a read. Bytes 0..16 are compared against `0x4537f0` and bytes
  16..32 against `0x452020` (`pcmpeqb` at `0x433c607` / `0x433c5ff`), the two
  masks are combined by `pand xmm0, xmm1` (`0x433c60f`), and
  `pmovmskb eax, xmm0` (`0x433c613`) and `cmp eax, 0xffff` (`0x433c617`)
  require all 16 combined bytes equal; the twin has the same instructions
  at `+0x130`. `verify.py` checks both constants and these instructions.
- Any other hash reads through `[rsi] + 0x928` and folds the result exactly
  as the adapter does.
- The result is stored at `+0x70` (`0x433c6c6` / `0x433c7f6`).

**Census** (`records.json`; every rel32 field of `.text`, every relocation
and the branches of the neighbours):

| Call of `0x3d48830` | Function (FDE) | Result buffer |
| --- | --- | --- |
| `0x2a4c889` | `0x2a4c480..0x2a4d0da` (`eth_getCode` callback) | `rsp + 0x10` |
| `0x2a4cc13` | `0x2a4c480..0x2a4d0da` | `rsp + 0x10` |
| `0x3c28acc` | `0x3c28a90..0x3c28d79` | `rsp + 0x10` |
| `0x433c64a` | `0x433c5d0..0x433c6f3` (preparation) | `rsp` |
| `0x433c77a` | `0x433c700..0x433c823` (preparation twin) | `rsp` |
| `0x434d44f` | `0x434d2c0..0x434d930` | `rsp` |
| `0x43c8ee8` | `0x43c8ec0..0x43c8f71` (adapter) | `rsp` |

The read has no `jmp`, `jcc`, RIP-relative, relocation or neighbour-branch
reference.

GOT `0x64e6458` is used by seven `call qword ptr [rip + ...]`, one in each
of seven functions:

| Call | Function |
| --- | --- |
| `0x2971802` | `0x2971760..0x2971888` |
| `0x299f385` | `0x299f1c0..0x299f4ce` |
| `0x299f5b3` | `0x299f4d0..0x299f676` |
| `0x4f02908` | `0x4f02780..0x4f029ff` |
| `0x54638f8` | `0x5463860..0x5463973` |
| `0x54794ae` | `0x54793e0..0x5479634` |
| `0x5479723` | `0x5479640..0x54797e6` |

The decoder `0x3d484f0` is called from the read (`0x3d488d8`) and from
`0x3d4b675`. One rel32-shaped window (`0x3d5b168`, inside a `je`) is not a
reference.

**Call-site decision.** A small evaluator runs each call from its return
address. It is given only the result words (tag and word `+8`) and stops at
the first branch on any other value. Six inputs the read can produce are
used: found, absent, backend error and decode error, each error with zero
and nonzero capacity. Six probes the read cannot produce are added: tags 0,
1, 2 and 6, 2^32+5 and 2^32+2.

| Result | Predicates in order | Outcome |
| --- | --- | --- |
| found | tag == 5; word `+8` nonzero | no drop |
| absent | tag == 5; word `+8` zero | no drop |
| error, capacity ≠ 0 (tags 3, 4, 6, 2^32+5) | tag ≠ 5; low dword ≥ 2; ≠ 2; capacity ≠ 0 | free message |
| error, capacity 0 | the same; capacity 0 | no drop |
| tags 0, 1 | tag ≠ 5; low dword < 2 | no drop |
| tags 2, 2^32+2 | tag ≠ 5; low dword == 2 | boxed drop |

All seven calls give this table. 21 code-byte controls (call → `jmp`, rel32
+ 1, first `jcc` inverted, one of each per call) each change their
function's derivation or fail it.

## Implementation and comparison

`src/node115-sstore-journaled/lib.rs` (MIT) gains three items. The change
adds code only; no existing item changes behaviour.

- `CodeReader`: the raw read, projected onto `Read` (tag 5 non-null is
  `Found`, tag 5 null is `Absent`, tags 3 and 4 are `Failed`).
- `code_by_hash`: the adapter. Found code is returned as read; absent code
  and errors give the default code.
- `prepare_code`: the preparations. Present code is kept; the
  keccak256("") hash gives the default without a read; any other hash goes
  through `code_by_hash`.

The crate's own 19 tests are unchanged.
`crosscheck/` is a separate crate (path dependency on the lane crate,
`Cargo.lock`, no other dependencies). `tests/code_reads.rs` replays every
vector:

- **Read lines (97).** Each line records its script and the hash the read
  was keyed with. The script fixes the expected tag and payload. A backend
  error must give 3 with its message, a decode error 4 with its message,
  absent or a null object 5 with null, and decoded object i 5 with object
  i. The observed set must equal {(3, message), (4, message), (5, null),
  (5, object)}.
- **Fold lines (194).** `code_by_hash` runs over a scripted reader and a
  default closure. The reader asserts that its key is the line's hash. These
  must match:
  - the returned code (default or object i);
  - the change of the default's `Arc::strong_count`;
  - each object's count change, less the reference the reader handed out
    (in #115 the codec's, held before the run);
  - the trace: the code read, the freed message, then the initializer.
- **Prep lines (412).** `prepare_code` runs on an account with the line's
  hash and its old code field. Code, counts and trace are compared as for
  fold lines. The hash is one of four non-empty hashes or keccak256("")
  itself. Two of the four are keccak256("") with one byte changed: byte 31
  (bytes 0..16 equal) and byte 0 (bytes 16..32 equal), so each half of the
  compare decides some lines. Both preparations, both
  static states, every script and the empty hash are covered. Present code
  is covered with every hash, including the empty one.

## Executed-code validation

**Stubs.** Every stub checks its arguments:

- The key builder gets receiver database `+0x928` and the 32-byte hash.
- The key view gets the key vector, then an empty vector, then flag 2.
- The backend gets handle `[[receiver + 0x18] + 0x40]` and the view.
- Value bytes and release get the returned handle. The length slot is
  zeroed before value bytes.
- The codec gets the slice twice and the flags.
- The formatter gets the template, the codec error, both Display functions
  and the hex string.
- The kind drop gets the payload.
- Every free matches its capacity.
- The initializer gets `0x64fdfc0`, and only when the state is nonzero.
- Each decoded object and the default static are real allocations with a
  strong count of 1 before the run. Their changes are recorded.

The Arc drop behind GOT `0x64e4fa8` and the abort are forbidden. Each read's
leaf-call sequence must equal the one its script implies.

**Scripts (97 per read).**

- Backend errors with first word 0, 0x18, 2^63-1, 2^63+1 and 2^64-1.
- Absent values with second word 0, 2, 0xffffffff, 2^32 and 2^33+2.
- Present values with second word 1, 0xffffffff00000001 and 2^32+1. Each is
  decoded with codec words 9, 0xffffffffffffff09, 0x5e5e5e5e5e5e5e09 and
  0x109, or decoded to a null object. Otherwise it fails with every kind byte
  0..=8, 10, 0x7f and 0xff, with zero and `0x5e` filler above the byte.
- Value lengths 0, 0x21, 0x48 and 0x100, with zero and nonzero message,
  payload and key capacities.

**Results.** Read tags: 3 ×5, 4 ×72, 5 null ×8 and 5 object ×12; never 0,
1 or 2. All runs together execute 99,688 instructions.

| Function | Executed | Not executed |
| --- | --- | --- |
| `0x3d48830` | 67/77 | landing pads from `0x3d48942` |
| `0x3d484f0` | 79/93 | landing pads from `0x3d48644` |
| `0x43c8ec0` | 44/52 | tag-2 boxed-drop arm `0x43c8f44..0x43c8f58`, `ud2` `0x43c8f6f` |
| `0x433c5d0` | 71/82 | boxed drop, old-code release (the field is null there), `ud2`, landing pad |
| `0x433c700` | 71/82 | the same arms of the twin |

`verify.py` requires exactly these unexecuted sets.

**Code-byte controls (20, in `emulate.py`).** Each patches #115 code and
regenerates the vectors. Every one changes the vectors and fails the
unchanged crosscheck; the generator rejects none.

- Read: found writes tag 6; a backend error writes tag 4; absent writes tag
  0; absent writes pointer word 1; the decoder result is compared with 4.
- Decoder: success writes tag 3; an error writes tag 3; the object is read
  from `+0x10`.
- Adapter: the tag is compared with 3; the null test is inverted; the error
  arm skips the message free.
- Preparations: the null test is inverted (`0x433c5d0`); the empty-hash test
  is inverted (`0x433c700`); the tag is compared with 4 (`0x433c700`).
- Preparations, each twin: only bytes 16..32 decide
  (`pand xmm0, xmm1` → `movdqa xmm0, xmm1`, `660fdbc1` → `660f6fc1` at
  `0x433c60f` / `0x433c73f`); only bytes 0..16 decide (`pand xmm0, xmm0`,
  `660fdbc0`).
- Found code gains a reference: the found arm's `jne` jumps to the default
  path's `lock inc` (adapter `0x43c8eff`; preparation `0x433c661`).

## Results and limitations

**`verify.py`:**

- FDEs 5/5, leaf FDEs 12/12, relocations 8/8.
- 69/69 instructions, 7/7 jump-table entries, 2/2 hash halves.
- 2/2 scans.
- 84/84 corruption controls rejected: one flipped byte per fact, 3 injected
  tag stores or `rbx` writes, and 2 injected vector stores.
- Census as tabled.
- One decision structure at 7/7 calls; 21/21 call-site controls.
- Vectors regenerated identically, with the unexecuted sets as stated.

**Rust:**

- 703/703 executed vectors match, in debug and release.
- The crosscheck passes 2/2 tests and the lane crate 19/19.
- `cargo clippy --all-targets -D warnings` and `cargo fmt --check` are clean
  for both crates.

**`mutations.json`:**

- 10/10 rule mutations fail the crosscheck:
  - found code replaced by the default;
  - absent code or an error giving a fresh empty code instead of the static;
  - the empty hash read like any other;
  - present code replaced;
  - only bytes 16..32, or only bytes 0..16, compared with keccak256("");
  - the read keyed by keccak256("") instead of the code hash;
  - the empty hash tested before present code;
  - found code taking an extra reference.
- 20/20 code-byte controls fail it.

**Limitations:**

- The leaves are models. Which backend states give an error, an absent
  value or a null object is not established. Neither changes the domain,
  because every tag store is a constant or a copy of the decoder's constant
  4.
- The landing pads are not executed.
- What the default code static holds (inferred: empty code, per
  `RE-011-code-object-prep-115`) is not read here.
- The callers beyond their first decision on the result are not examined.
  The GOT callers' use of the returned code is not examined either.
- The decoder's second caller `0x3d4b675` is not analysed.
- `RE-011-node115-state-read-tags` uses the same Capstone access flags in
  its scan. Its functions' vector stores through `rbx` are all at `+8` or
  above, so its result stands.
- No component gate is requested.

## Corrections (review findings)

**Finding 1 (bytes review).** The first version (vectors SHA-256
`821781ca...ba09b`, 694 lines) did not observe the `pand` that combines the
two halves of the keccak256("") compare. Its non-empty hashes were bytes
0..31, 32 × `ff` and keccak256("") with byte 31 changed; none equals
keccak256("") in bytes 16..32 only. Reproduced before the fix:

- With `pand xmm0, xmm1` patched to `movdqa xmm0, xmm1` at `0x433c60f`, at
  `0x433c73f` or at both, the regenerated vectors were byte-identical to the
  committed file.
- The rule `account.code_hash[16..] == KECCAK_EMPTY[16..]` passed the
  crosscheck (2/2). The rule comparing only bytes 0..16 already failed it.

The fix adds hash 3 (keccak256("") with byte 0 changed to `c4`), pins
`pand` and `pmovmskb` of both twins in `verify.py`, and adds the
single-half code-byte controls and rule mutations above. Each now fails the
crosscheck.

**Finding 2 (evidence review).** Four rule mutations passed the first
version's crosscheck (2/2). Reproduced before the fix:

- The read keyed by keccak256("") instead of the code hash survived: the
  scripted reader ignored its key, and every fold line used hash 0.
- The empty hash tested before present code survived: the only present-code
  line had hash 0.
- Found code taking an extra reference
  (`std::mem::forget(Arc::clone(&code))`) survived: only the default's count
  was compared.
- The bytes-16..32 rule survived (finding 1).

The fix:

- Every read and fold line records its hash (`h<i>`). The scripted reader
  asserts that its key is that hash.
- Present code is prepared with the empty hash and with each other hash,
  under both static states.
- The decoded objects are real allocations with a count, so each line
  records every object's count change.
- Rule mutations and two code-byte controls for these cases were added.
  The controls send found code through the `lock inc` of the default path:
  `jne` retargeted at `0x43c8eff` (`753d` → `7537`) and at `0x433c661`
  (`7548` → `7542`). They give object deltas of 1.
- Each new mutation and control fails the crosscheck. The hashes and
  `verify.py` pins are those of finding 1.

Next question: what does `0x3d4b410` read and decode with `0x3d484f0`, and
which result tags does it write?
