# RE-010 #3925: which ledger event does vault creation record on node #115, and through which sink?

- Component ID: `vaults` (issue #3925). Follows `RE-010-node115-vault-ledger-events`, whose next question this is.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `d14cdc71dd` at the start. No reference source; the type and
  field names are strings the #115 serializer `0x53d2ff0` writes.
- Claim status: **observation** for the call census, the delta images, the sinks and receivers, and what
  `Vault::new` (`0x44ae320`) does after the move core. All of these come from interpreting the real bytes.
  The choice of `fee` by the flag byte is an **observation** from the static CFG plus runs of both tails
  (section 4; corrected after review, see "Review correction"), and the whole-byte reading of the flag test is
  an **observation** from runs of the real test and `je` for all 256 byte values (section 4, "Review correction 2").
  The flag's domain is an **observation** from a reference census and a static reaching-definition check under
  the stated ABI and aliasing assumptions ("Review correction 3"): every #115 entry into the three bodies passes
  the constant 0, so `fee` is always 10000.0 and the non-zero (fee 0.0) tail is unreachable in #115.
  Where the tails' amount, vault and first users key come from is an **observation** under stated assumptions
  ("Review follow-up: frame slots"): they are the bodies' entry copies of the closure's pointees at +0x78, +0x70
  and +0x68, unchanged on every path to both tails, and the amount word is action qword +0x40, the same word
  `Vault::new` hands the move core as the deposit. **Inference**, marked where used: that A, the key listed first
  in the users vector, is the creator. **Unresolved**: writes by callees through the frame addresses listed in
  `static.slot_provenance` (not analysed), and who drains the recorded rows.
- Scope included: the tails of the three bodies that call `Vault::new` through slot `0x64e7b90`, from each of
  the two points where the fee is chosen (the `xorpd` tail and the `movsd [0x459380]` tail) to their sink call;
  the flag test that selects between them, read as an intra-FDE CFG. Also `Vault::new` from the move-core return
  (`0x44ae5b3`) to `0x44ae3a7`, the LedgerDelta serializer on the recorded deltas, and the arithmetic branch of
  `0x421dc00`. For the frame slots: each body's entry copies and the paths from them to the tails, how
  `Vault::new`'s `r9` and deposit word reach the move core, and the outers' loads of action +0x40. Excluded: the
  rest of each body's start (action decoding, guards), `Vault::new`'s validation before the move core
  (`RE-007-node115-vaults-closure`), the move core itself (`vaults-move-core-115`), the drop glue
  bodies, the sinks' own behaviour (`RE-010-node115-vault-ledger-events`), allocation failure and unwinding.

## Reproduce

```sh
d=research/work-items/RE-010-node115-vault-create-ledger-event
python3 $d/verify.py          # about 7 s; recomputes everything and must equal records.json byte for byte
python3 $d/mutants.py         # about 90 s; twelve weakened copies of verify.py must each fail check mode
(cd $d && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3 with Capstone 5.0.7 and `tools/x86_115.py` (unchanged). `--write` regenerates `records.json`. The
script checks the digest, the slots, the FDE extents and the call census. It then interprets the real bytes from
the stated entry points. Callees are recording hooks, except `0x421dc00` (its real bytes run in a second
interpreter, as in the ledger-event packet) and the serializer. The node is never executed. Frames and state
are controlled memory images.

## Evidence

### 1. Census (static)

Slot `0x64e7b90` (`R_X86_64_RELATIVE` → `0x44ae320`) is called three times in `.text`. Each caller is a body
of the family the ledger-event packet found for vault transfers, and each makes the same three calls in this
order:

| body (FDE) | `Vault::new` | `0x421dc00` | sink | receiver | mode byte |
|---|---|---|---|---|---|
| inner A `0x559ac10..0x559c260` | `0x559b1b4` | `0x559baae` | `0x559baf2`, slot `0x64ebc18` → `0x51fb310` (recording) | state `+0x7c0` | `+0x170a` |
| inner B `0x559e900..0x559ff73` | `0x559eea4` | `0x559f79e` | `0x559f7fe`, slot `0x64e6ad0` → `0x3fbb2a0` (discarding) | state `+0xb9b` | `+0xb9a` |
| arm `0x2c3d6a0..0x2c3e8ae` | `0x2c3dc3e` | `0x2c3e438` | `0x2c3e498`, slot `0x64e6ad0` (discarding) | state `+0xb9b` | `+0xb9a` |

`Vault::new` (`0x44ae320..0x44ae805`) calls no sink. Its slot calls are free (`0x64df4a0`), `0x64df4c0`,
`memcpy` (`0x64df508`) and the move core (`0x64e7bb0`, at `0x44ae5ad` after `mov r9d, 1` at `0x44ae5a7`). Its
direct calls are `0x44e0b60`, `0x44e1250` and `_Unwind_Resume`. `0x44e1250` starts with the LedgerDelta niche
decode (`0x44e125c`..`0x44e1274`: index = `word ^ 2^63` for a negative word, else `0x15`, the same decode as the
serializer), so it is read here as the LedgerDelta drop (inference from the shape).

### 2. What `Vault::new` does with the move core's result (real bytes from `0x44ae5b3`)

- **Ok.** The move core returned head `2^63+4` (`vaultDeposit`). `Vault::new` copies all 0xb0 result bytes to
  `rsp+0x238` and passes that copy to `0x44e1250`, which drops it. It then copies the new vault's 0xb8 bytes
  (`rsp+0xc8`) to output `+8` and stores 0 at output `+0` (Ok). The deposit delta goes nowhere else.
- **Err.** The move core returned `2^63+0x19` (`0x44ae5bb`). Result bytes `+0x10..+0x80` go to output
  `+0x10..+0x80`, output `+0` is 1 (Err), and `0x44e0b60` drops the new vault (`rsp+0xc8`). Output `+8..+0x10`
  and `+0x80..` are not written.

### 3. What the three bodies record (real bytes from the entry points below)

Entry and stop: inner A `0x559b989`..`0x559baf8`, inner B `0x559f679`..`0x559f804`, arm `0x2c3e2fb`..`0x2c3e49e`.
Every body builds the same delta and differs only in the sink:

| delta offset | content | instructions (inner A) |
|---|---|---|
| `+0x00` | `2^63+3` (`vaultCreate`) | `0x559b9f5` `movabs`, `0x559b9ff` `add rax,3`, `0x559ba03` store |
| `+0x08` | `usdc` = u64 frame word converted to f64 (`0x451210`/`0x450170` magic), divided by 1e6 (`0x4599a0`) | `0x559b98d`..`0x559b9e3` |
| `+0x10` | `fee` = 0.0 (`xorpd xmm0,xmm0`) on this tail; 10000.0 on the flag-0 tail (section 4) | `0x559b989` or `0x559b907`, `0x559b9ec` |
| `+0x18` | `vault`, the 20-byte frame address at `rsp+0x90` | `0x559b9c3`..`0x559b9da` |
| `+0x2c..+0xb0` | not written: the buffer's previous contents | |

The u64 frame word is `[rsp+0xb8]` in both inner bodies and `[rsp+0x88]` in the arm. The run with
`0x8000000000000401` gives `usdc` = `0x42a0c6f7a0b5ed8e`, which is the unsigned value divided by 1e6.

The serializer, run on each recorded delta, writes `{"type": "vaultCreate", "vault": … (+0x18), "usdc": … (+0x08),
"fee": … (+0x10)}`. These are the field offsets that `RE-010-node115-vault-ledger-events` lists for index 3.

The other sink arguments:

- users: `Vec{cap 2, ptr, len 2}` in a fresh 0x28-byte allocation. It holds the frame key at `rsp+0x210` (arm:
  `rsp+0x1e0`), then the vault address. Inference: the first key is the creator, the identity A that
  `RE-001-node115-vault-create-context` follows into `0x44ae320`;
- time: the 12 bytes at state `+0x60`;
- hash: when the dword at state `+0` is 1, `0x421dc00(out, mode = byte state+0x170a` (inner A) or `+0xb9a`
  (inner B, arm)`, a = [state+0x28], b = [state+8], c = 0)`. Otherwise it is 32 zero bytes and `0x421dc00` is not
  called. This is the same rule as the vault transfer bodies;
- inner B and the arm copy the delta (`memcpy` 0xb0 to `rsp+0x100` / `rsp+0xb0`) and pass the copy. Inner A passes
  the buffer itself.

So vault creation records a **`vaultCreate`** (index 3), not a `vaultDeposit`, and only inner A records it, through
the recording sink `0x51fb310` with the same receiver (`state+0x7c0`) as the vault transfer events. The move core's
own `vaultDeposit` for the initial deposit is dropped inside `Vault::new`. `fee` depends on the flag byte that is
also `Vault::new`'s `r8` (section 4): 10000.0 when it is 0, 0.0 otherwise.

### 4. The fee follows the flag byte (review correction; static CFG plus real-byte runs of both tails)

Each body tests one byte before building the delta, and the two sides of that test load different fees:

| | inner A | inner B | arm |
|---|---|---|---|
| flag byte | `r12b` = byte `[rsp+0xb0]` (`0x559b08e`) | `r12b` = byte `[rsp+0xb0]` (`0x559ed7e`) | byte `[rsp+0x18]`, stored once from `byte [rdi]` (`0x2c3d71f`, `0x2c3d722`) |
| same byte as `Vault::new`'s `r8` | `0x559b18e movzx r8d,r12b` | `0x559ee7e movzx r8d,r12b` | `0x2c3dc1b movzx r8d,byte [rsp+0x18]` |
| test, `je` to the flag-0 side | `0x559b40e test r12b,r12b`, `je 0x559b51f` | `0x559f0fe`, `je 0x559f20f` | `0x2c3deb3 cmp byte [rsp+0x18],0`, `je 0x2c3dfdc` |
| flag-0 side charges | slots `0x64e7170` (`0x559b58f`) and `0x64e7918` (`0x559b5b8`), `rdx = 0x2540be400` | same slots, same `rdx` | `0x2c3e04a`, `0x2c3e06e`, same `rdx` |
| flag-0 tail | `0x559b907 movsd xmm0,[0x459380]`, `jmp 0x559b98d` | `0x559f5f7`, `jmp 0x559f67d` | `0x2c3e27f`, `jmp 0x2c3e31d` |
| non-zero tail | `0x559b989 xorpd xmm0,xmm0` | `0x559f679` | `0x2c3e305` (block from `0x2c3e2fb`) |
| fee store (delta `+0x10`) | `0x559b9ec` | `0x559f6dc` | `0x2c3e37c` |

`0x459380` holds `00 00 00 00 00 88 c3 40` = f64 10000.0. The `jmp` skips the `xorpd`, and from the join to the
store the code is straight-line and does not write `xmm0`. `verify.py` builds each FDE's successor map (calls
assumed to return, which can only add paths) and checks, for all three bodies:

- from the flag-0 side the 10000.0 load is reachable and the `xorpd` is not;
- from the non-zero side the `xorpd` is reachable and the 10000.0 load is not;
- both sides reach the sink call, and neither side reaches an indirect jump;
- both charge slots are called with `rdx = 0x2540be400` only on the flag-0 side;
- no path from the flag load (store) through `Vault::new` to the test writes `r12` (inner bodies) or stores over
  `[rsp+0x18]` (arm). On that path `rsp` moves only by `Vault::new`'s two argument pushes and their
  `add rsp,0x10`.

The test reads the whole byte. `static.fee_branch` records each test instruction with its bytes and its `je`:
`test r12b,r12b` (`45 84 e4`) in both inner bodies and `cmp byte ptr [rsp+0x18],0` (`80 7c 24 18 00`) in the arm.
`flag_test_runs` runs those two real instructions for every byte value 0..0xff in each body (768 runs; the inner
bodies with `r12` = the value, as `movzx r12d` leaves it, the arm with the value at `[rsp+0x18]` in a patterned
frame) and stops at the first successor of the `je`. In all three bodies only 0 reaches the flag-0 side; the other
255 values, 1, 2 and 0x80 among them, reach the non-zero side and so the `xorpd` tail (fee 0.0).

The flag-0 tails run with the same frames and hooks as section 3 (`entry = fee_load`; the arm's flag-0 path
addresses the state through `rbp`, `0x2c3dfdc`/`0x2c3e275`, so that run enters with `rbp` = the state image,
which the no-fee entry loads from `[rsp+0x30]` itself). All six runs record head `2^63+3`, the same `usdc`,
`fee` = `0x40c3880000000000` (10000.0), the vault at `+0x18`, and the same sink, receiver, users, time and hash
as the no-fee runs. The serializer names the same three fields.

`RE-001-node115-vault-create-context` shows that on the creation path `0x2bdd3b0 -> 0x2c3c800 -> 0x2c3d6a0` the
pointed-to byte is the zero stored at `0x2bdd74d` and the arm calls `Vault::new` with `R8B = 0`. The arm's `r8`
load and its test read the same byte with no store between them (above), so that path takes the flag-0 side: it
charges `0x2540be400` (10,000 USDC in 1e6 units; `RE-010-node115-vault-dispatch` lists the extra 10,000,000,000
the direct `0x2c3d6a0` path requires) and builds `fee` = 10000.0 before the discarding sink. "Review correction 3"
shows that this is the only path into the arm and that inner A and inner B are reached the same way, each with
the constant 0: all three bodies always take the flag-0 side in #115.

## Review correction

The first version of this packet ran only the tails after the `0x370e9c0` call (`0x559b989`, `0x559f679`,
`0x2c3e2fb`) and concluded that `fee` is "the constant 0.0 at all three sites". A bytes review found the second
predecessor of each join, the `movsd [0x459380]` tail. Those runs are unchanged and still pass; they now describe
only the non-zero-flag side. The section 3 conclusion, the planned Rust and the controls were corrected; the flag
test, the CFG checks, the six flag-0 runs and three controls on the choice were added.

## Review correction 2

An evidence review found that the Rust tests used only the flag values 0 and 1, so the mutant
`fee: if flag & 1 == 0 {..}` passed all 12 tests although the bytes test the whole byte. Confirmed and fixed; the
model itself (`flag == 0`) was already right and is unchanged:

- `static.fee_branch.<body>` gains `test_insn` (mnemonic, operands, bytes) and `jcc_insn`; `flag_test_runs` holds
  the 768 real-byte runs of section 4. Existing records are unchanged;
- two new byte controls show that the runs see a partial-byte test: the arm's `cmp byte [rsp+0x18],0` becomes
  `test byte [rsp+0x18],1` (`0x2c3deb3` `80 7c` → `f6 44`, `0x2c3deb7` `00` → `01`), which sends the 128 even values,
  2 and 0x80 included, to the flag-0 side; inner A's `je` becomes `jns` (`0x559b412` `84` → `89`), which sends
  0..0x7f there;
- the Rust create tests read `test_insn`, `jcc_insn` and `flag_test_runs`, require a whole-byte zero test, and
  check `VaultCreate::from_frame` and `create_events` for all 256 flag values against the tail each value's run
  reaches (2 and 0x80 explicitly on the 0.0 side). The low-bit and top-bit (`flag & 0x7f == 0`) mutants join
  `rust_mutants.py`; both pass the previous tests and fail the new ones.

On the byte's domain (reframed by "Review correction 3"): `Vault::new` zero-extends its `r8b`
(`0x44ae4ed movzx edx,r8b`; `rdx` is not written again before `0x44ae577 mov [rsp+0xc8],rdx`) into the +0 word of the
context it passes to the move core (`0x44ae596 lea rsi,[rsp+0xc8]`), the word `RE-001-node115-vault-create-context`
calls the raw mode. The move core reads that word (`0x44ae82a mov r15,[rsi]`) and compares it with 1 (`0x44ae82d`)
and with 2 (`0x44ae911 cmp r15d,2`; `raw_mode` in `src/vaults/src/deposit.rs`). These static facts stay in
`static.mode_word`, but they say nothing about the flag the create bodies receive: the move core is shared, and its
other three call sites (`0x5595a4b` in `0x5594f60`, `0x5599395` in `0x55988f0`, `0x2c40022` in `0x2c3f5e0`;
`RE-010-node115-vault-move-core-callers`) pass context pointers loaded from their own frames (`0x5595a38
mov rsi,[rsp+0x28]`, `0x2c40012 mov rsi,[rsp+0x20]`). The compares serve those callers. On the `Vault::new` path the
word is the create flag, which is 0 on every #115 entry.

## Review correction 3

A bytes review found that the flag's domain was left open although the bytes settle it: every entry into the
three bodies passes the constant 0. Confirmed independently and recorded in `static.flag_domain`:

- **Census** (`flag_census`). One pass over `.text` finds every rel32 `call`/`jmp` (`e8`/`e9`), rel32 `jcc`
  (`0f 80..8f`) and `[rip+disp32]` operand (0, 1, 2 or 4 immediate bytes after it) that resolves to a body, wrapper,
  outer function, `Vault::new` or slot `0x64e7b90`. It adds `.rela.dyn` addends of any type and the address as an
  8-byte value anywhere in the file outside `.rela.dyn`. The complete lists are:

  | body | its references | wrapper (FDE) | its references | outer (FDE) | its references (recorded only) |
  |---|---|---|---|---|---|
  | inner A `0x559ac10` | calls `0x559139a`, `0x55913fc` | `0x5591200..0x5591630` | call `0x54a4b9c` | `0x54a45a0..0x54a4ca2` | call `0x532e9fa` |
  | inner B `0x559e900` | calls `0x558fb7a`, `0x558fbdc` | `0x558f9e0..0x558fe10` | call `0x54a52ac` | `0x54a4cb0..0x54a53b2` | call `0x532e84a` |
  | arm `0x2c3d6a0` | calls `0x2c3c8fa`, `0x2c3c95b` | `0x2c3c800..0x2c3cb7b` | call `0x2bdd9ac` | `0x2bdd3b0..0x2bddab2` | call `0x283b3ba` |

  No body or wrapper is address-taken (no `[rip]`, relocation or absolute reference). `Vault::new` is named only by
  the RELATIVE slot `0x64e7b90`, and that slot only by the three bodies' `call [rip]` (`0x2c3dc3e`, `0x559b1b4`,
  `0x559eea4`).
- **Constant in the outer function** (`outer_constant`; the three 1794-byte outer functions are clones). Each stores
  `c6 44 24 07 00 mov byte [rsp+7],0` (`0x54a493d`, `0x54a504d`, `0x2bdd74d`): the only write to that byte in the
  FDE. It then runs `lea rax,[rsp+7]` (`0x54a4b5b`, `0x54a526b`, `0x2bdd96b`) and `mov [rsp+0x108],rax`
  (`0x54a4b60`, `0x54a5270`, `0x2bdd970`), the only write to that slot. That slot is closure +0x88 for the closure
  `lea r8,[rsp+0x80]` (`0x54a4b8c`, `0x54a529c`, `0x2bdd99c`) passed to the wrapper call. The store, the pointer
  and the closure `lea` lie on every intra-FDE path to the call. `r8` is not written between the `lea` and the
  call. `rsp` moves only in the prologue and epilogue, and the only rsp-derived address at or below `[rsp+7]` is
  that `lea`; every other one is `rsp+0x20` or higher.
- **Wrapper pass-through** (`wrapper_pass`). `0x5591200` and `0x558f9e0` store their incoming `r8` at `[rsp+0x20]`
  (`0x5591211`, `0x558f9f1`) and reload it as `rsi` right before each body call (`0x5591392`/`0x55913f4`,
  `0x558fb72`/`0x558fbd4`). `0x2c3c800` keeps it in `r14` (`0x2c3c811`) and passes `mov rsi,r14` (`0x2c3c8f4`,
  `0x2c3c955`). On every path from the keep to a reload the slot (or `r14`) is neither written nor read. `rsi` is
  not written between the reload and the call. No rsp-derived address at or below `[rsp+0x20]` exists. Every
  `rsp` store of the wrapper ends inside its own frame (highest end `0x128` of `0x198`; arm `0xb4` of `0x188`).
- **Body entry and flag slot** (`body_flag`). Each body runs straight-line code with no call or branch from its
  entry to `mov rbp,rsi` (arm `r13`), `mov rdi,[rbp+0x88]` and `movzx r15d,byte [rdi]` (arm `edx`). Before that read
  it writes only its own frame and `[rdx+0x58]` (`rdx` = the incoming state argument). Inner bodies:
  - `r15` is not written between the read and `mov [rsp+0xb0],r15b` (`0x559ad2d`, `0x559ea1d`). Both sides of the
    early `test r15b,r15b` (`0x559ad11`) pass through that spill;
  - the spill lies on every path to the reload `0x559b08e`/`0x559ed7e`. Nothing between them writes `[rsp+0xb0]` or
    moves `rsp`;
  - the reload lies on every path to `Vault::new`'s `r8` and to the flag test (`fee_branch` shows `r12` is not
    written on the way).

  The arm stores the byte at once (`0x2c3d722 mov [rsp+0x18],dl`), and that store lies on every path to its `r8`
  load and its test. No rsp-derived address at or below the flag slot exists on any path to the slot's reads.

So on every #115 entry the flag is 0. Every body then takes the flag-0 side: it charges `0x2540be400` and stores
`fee` = 10000.0 from `[0x459380]`. `Vault::new` receives `r8b = 0` (raw mode 0) at all three of its call sites.
The `xorpd` tails (`0x559b989`, `0x559f679`, `0x2c3e2fb`) and `Vault::new`'s non-zero raw mode are unreachable in
#115. The runs of those tails, the 768 flag-test runs and the 256-value Rust tests stay as properties of the body
code; for every value other than 0 they cover an input domain #115 never supplies.

Assumptions, as for any static reaching-definition argument:

- callees follow the SysV ABI: `rbx`, `rbp`, `r12`–`r15` and `rsp` survive calls. This is used for `r15` in the
  inner bodies and `r14` in `0x2c3c800`;
- a write through a pointer to a stack object stays inside that object. Here all such pointers start above the
  checked slot;
- pointers a function received from its caller (state, output, action) do not point into its frame.

Ten byte-level controls must each fail the check they target (10/10 detected, `flag_domain_controls`; "Review
correction 5" adds four and makes each control name the condition it fails):

- the outer stores 1 instead of 0 (`0x54a4941`, `0x54a5051`, `0x2bdd751`);
- `0x54a4ab9 mov qword [rsp+0x20],0` writes `[rsp+4]` instead (`0x54a4abd`), a second write over the flag byte;
- `0x5591216 mov [rsp+0x30],rcx` writes `[rsp+0x20]` instead (`0x559121a`), overwriting the kept closure;
- `0x2c3c814 mov r13,rcx` becomes `mov r14,rcx` (`0x2c3c816`);
- `0x559aeb1 mov [rsp+0x228],r9` writes `[rsp+0xb0]` instead, between the spill and the reload;
- `0x559ad16 mov r9,[rsp+8]` becomes `mov r15,[rsp+8]` (`0x559ad18`), between the read and the spill;
- inner B reads closure +0x80 instead of +0x88 (`0x559e948`);
- an added RELATIVE relocation names inner A, which makes it address-taken.

The Rust side keeps its model (`fee` = 10000.0 for flag 0, 0.0 otherwise). It labels the 256-value tests as
body-level properties and adds `vault_create_flag_domain_is_zero_on_every_entry`. That test reads `static.flag_domain`
and requires the domain `{0}` for every body, the fee tail its run reaches, and `create_events` with flag 0 giving
`fee` 10000.0.

## Review follow-up: frame slots (amount, vault, first users key)

The review asked for the frame slots the fee tails read to be traced back to the body's arguments, statically
and with an on-path no-store check. The records are `static.slot_provenance`, `static.vault_new_deposit` and
`static.outer_word`.

**Entry copies.** Each body receives the closure in `rsi` and copies three pointees into its frame in straight-line
code, before its first call or branch. A tracker follows the register copies from `rsi`, and its result must equal
this table:

| Body | closure +0x68 → A (20 B) | closure +0x70 → B (20 B) | closure +0x78 → u64 |
| --- | --- | --- | --- |
| inner A `0x559ac10` | `rsp+0x50`, `rsp+0x210` (first user) | `rsp+0x70`, `rsp+0x90` (vault) | `rsp+0xb8` |
| inner B `0x559e900` | `rsp+0x50`, `rsp+0x210` | `rsp+0x70`, `rsp+0x90` | `rsp+0xb8` |
| arm `0x2c3d6a0` | `rsp+0x70`, `rsp+0x1e0` | `rsp+0x40`, `rsp+0x90` | `rsp+0x88` |

The arm also copies the flag byte to `rsp+0x18` in the same block. A and B are the names
`RE-001-node115-vault-create-context` uses for the two 20-byte identities.

**Unchanged to both tails.** The tails read these slots after the join. The amount is read at
`0x559b98d`/`0x559f67d`/`0x2c3e31d`, the vault at four instructions (delta +0x18 and `users[1]`) and the first user
at two (`users[0]`); all are listed in the records. For every such read, and every entry store it covers:

- the store dominates the read;
- on every intra-FDE path from the store to the read, cycles through the read included, no instruction writes
  those bytes through `rsp`. An indexed `rsp` store counts as a write to any byte, and so does a write through a
  register that may hold a frame address (`frame_writes`, "Review correction 4") that lands on them;
- `rsp` moves only by `Vault::new`'s `push rbx; push rax` … `add rsp,0x10`;
- no frame address inside the slot, or at an unknown offset, reaches a callee or memory (`frame_escapes`, "Review
  correction 6").

The CFG check does not use the flag's domain, so these paths run through both fee tails (`0x559b907` and
`0x559b989` in inner A).

A frame address below a slot that reaches a callee on those paths could reach the slot only through a callee that
writes past the object it was given. For the amount and vault slots there is exactly one such address, the entry
copy of A:

- in the inner bodies, `lea rdx,[rsp+0x50]` (`0x559b7ff`, `0x559f4ef`) is `rdx` at the call `0x559b804`/`0x559f4f4`
  to `0x4ef4560`, a SipHash-1-3 keyed by two state words. It hashes 0x14 bytes through `0x4ecead0`;
- in the arm, `lea rsi,[rsp+0x70]` (`0x2c3e270`) is `rsi` at the call `0x2c3e27a` to `0x2a8a8e0`.

The first-user slot has 24, 24 and 18 such rows (`Vault::new`'s result object, lookup buffers), listed in
`escapes_below` as `[address, carrier, frame offset]`. Their callees are not analysed.

**`Vault::new`'s deposit.** `Vault::new`'s `r9` is the closure itself, not a field of the `rsp+0x300` struct:

- the inner bodies keep the closure in `rbp` (`mov rbp,rsi`) and spill it to `[rsp+0x10]` (`0x559ad28`,
  `0x559ea18`). They reuse `rbp`, then reload it at `0x559b1aa`/`0x559ee9a` right before `mov r9,rbp`;
- the arm keeps it in `r13` (`0x2c3d6b4`) and spills it to `[rsp+8]` (`0x2c3d7b3`). It reuses `r13` at
  `0x2c3d9bb` and reloads it at `0x2c3db1c` before `mov r9,r13` (`0x2c3dc39`).

The checks: the keep dominates the spill, and the spill dominates the reload. Nothing stores to the spill slot in
between, and every other write to the register reaches the `r9` move only through the reload.

`Vault::new` (`0x44ae320`) reads qword `[r9+0x40]` first (`0x44ae347`). It moves the word unchanged to `rcx`
(`0x44ae5a1`) for the move-core call through `[0x64e7bb0]` (`0x44ae5ad`). The call is reached only past
`cmp rax,r11` (`r11` = `0x0ccccccccccccccc`) with `jae`, and `cmp rax,0x5f5e0ff` with `ja`. So the move core
receives the deposit only when 99,999,999 < deposit < `0x0ccccccccccccccc`.

`Vault::new`'s other closure reads are +0x10 to +0x38, after which `r9` is reloaded from the first stack argument.
`rsi`, kept in `r10`, is read only as the 20-byte B.

**The outer.** The three outers share one layout. In each, `rbx` is the incoming `rcx` (outer+0x11) at both
loads of qword `[rbx+0x40]`:

- outer+0x119 stores the word to `[rsp+0x120]`, whose address goes to closure +0x78 (`[rsp+0xf8]`);
- outer+0x522 copies `[rbx+0x40..0x50]` to closure +0x40 (`[rsp+0xc0]`).

Between the two loads, `rbx` is spilled to `[rsp+0x10]`, reused, and reloaded, checked as above. The outer writes
nothing through `rbx`. The three words are not rewritten on any path to the wrapper call, and only the closure's
pointer to `[rsp+0x120]` takes that word's address. So the `vaultCreate` `usdc` and the deposit `Vault::new` hands
the move core are two loads of the same action word.

Assumptions, in addition to those in "Review correction 3":

- callees given the frame addresses in `escapes_below` write only inside the objects they were given, and those
  objects end below the slots;
- a callee reads a frame qword only at or above the lowest frame address it was given (`frame_escapes` follows the
  frame addresses held in those qwords);
- no callee writes action +0x40 between the outer's two loads;
- neither the wrapper nor the body's code before the entry reads writes the outer's `[rsp+0x120]` or closure words.

None of these assumptions is checked.

Fourteen byte-level controls must each fail the check they target (14/14 detected, `slot_controls`; three more
are listed under "Review correction 4"):

- `0x559b7e4 movaps [rsp+0x100],xmm0` is retargeted to `[rsp+0xb0]`, then `[rsp+0x90]`, then `[rsp+0x210]`. Each
  is a store over the amount, vault or first-user slot on its path;
- `0x559ad86 lea rsi,[rsp+0x140]` is moved to `[rsp+0xb8]`;
- `0x559b7ff lea rdx,[rsp+0x50]` is moved to `[rsp+0x58]`;
- inner B's entry load at `0x559e93a` reads closure +0x70;
- the arm's `0x2c3d714` copies the amount to `[rsp+0x80]`;
- `0x559b1ba add rsp,0x10` becomes `add rsp,0x18`;
- `0x559aeb1` (inner A) and `0x2c3d94c` (arm) store over the closure spill before its reload;
- `0x44ae4a8 xor ebp,ebp` becomes `xor eax,eax` between the deposit load and `mov rcx,rax`;
- `Vault::new` reads `[r9+0x38]`;
- the inner A outer's `0x54a47b3` stores over `[rsp+0x120]`;
- the arm outer's wide load reads `[rbx+0x48]`.

The Rust model is unchanged, because `from_frame` takes the word itself. The `create_events` documentation now
cites these records.

## Review correction 4: stores Capstone does not flag, and frame addresses across branches

An evidence review found that the no-store checks missed two kinds of write. Both are confirmed on #115:

- Capstone 5.0.7 leaves `CS_AC_WRITE` unset on the memory destination of `movups` and `movupd` and reports it as
  READ. Examples are `0x44ae75f movups [rsp+0x270],xmm3` and `0x559af60 movupd [rdx],xmm0`. The old `mem_writes`
  missed 26 stores in inner A, 26 in inner B, 20 in the arm, 27 in `Vault::new` and 4 in each outer. Of those,
  11, 11, 8 and 20 go through `rsp`. By mnemonic they are 42 `movupd` and 69 `movups`. A probe of single
  encodings found the same gap for `movq`, `movlps`/`movhps`/`movlpd`/`movhpd`, `movnt*`, `pextr*`/`extractps`,
  `fstp`, `fnstcw`, `stmxcsr` and `lock cmpxchg` stores.
- `lea_writes` followed a register loaded by `lea r,[rsp+d]` only up to the first branch or call. In inner A,
  `0x559bc85 lea rcx,[rsp+0x258]` reaches `0x559bcad` and `0x559bcb9` past a `je`, and `0x559bdd8` and
  `0x559bde4` repeat that pattern. None of these writes lands on a slot.

The fix:

- `mem_writes` now counts the first operand as written when it is memory and the mnemonic is not one that only
  reads it (`READ_ONLY_FIRST`: `cmp`, `test`, `bt`, `push`, `call`, jumps and similar). This over-approximates
  writes, which can only make the no-store checks stricter. A rep string store gets an open size, covering every
  byte from its start up. The arm's flag-byte check in `fee_branch` and the `[rsp+0xc8]` check in `mode_word`
  read `op.access` directly; both now use `frame_store`.
- `frame_writes` replaces `lea_writes`. It is a forward dataflow over each FDE's CFG from its start. It tracks
  which registers, and which frame qwords, may hold a frame address, as a set of offsets from `rsp` or "any".
  The tracking runs through `lea`, `mov`, `add`/`sub` with an immediate, `xchg`, `cmov`, reloads of a frame qword,
  and calls (callee-saved registers survive). Any other register write that reads a frame address makes the
  result "any". A store through such a register counts as a frame write at each possible offset; a store at an
  unknown offset counts as any byte. The analysis fails if a frame address is stored anywhere except a known
  frame qword, or moves into a vector register. Neither happens in the ten FDEs.
- Every no-store check now goes through `frame_store`: the slot paths, the closure spills (`reg_kept`), the outer's
  words, the outer's flag byte and closure +0x88, the wrapper's closure slot and frame end, the body's
  `[rsp+0xb0]` spill, the arm's `[rsp+0x18]` and `Vault::new`'s `[rsp+0xc8]`.

`static.frame_flow` records, for the three bodies, wrappers and outers and for `Vault::new`, the register stores
into the frame and the frame qwords that hold frame addresses. Inner A has 7 register stores and inner B 7 (all at
`rsp+0x108` or above), and the arm has 1 (`0x2c3da00`, `rsp+0xb8`, 16 bytes). None overlaps a slot. The outers have
none: their frame addresses sit in the closure qwords `rsp+0x80`, `+0xf0`, `+0xf8`, `+0x100` and `+0x108`. Every
check and record from the earlier reviews is unchanged under the fix. The only additions are `static.frame_flow`
and the new controls, so the conclusions hold.

New assumption, not checked: a callee does not return an address into its caller's frame. A call handed a frame
address could in principle return one in `rax`. `writes_if_callees_returned_frame_addresses` lists the writes
whose verdict depends on this, with `failures_if_callees_returned_frame_addresses`:

- the wrappers' `[rbp+0x30]` counter (`0x5591320`, `0x558fb00`), through the pointer `0x582c0a0` returns for
  `rdi = rsp+0x40`;
- five stores in each inner body, all `[reg+0x10]`/`[reg+0x18]` updates with an overflow check (inner A
  `0x559b8ef`, `0x559b903`, `0x559bd21`, `0x559bd35`, `0x559be4e`; inner B `0x559f5df`, `0x559f5f3`, `0x559fa33`,
  `0x559fa47`, `0x559fb61`). In inner A, `0x559b8ef` and `0x559b903` write through `r14` = the result of
  `0x582c250(rdi = rsp+0x140)`, an entry built after the `0x4eff000` lookup. They fall through to the flag-0 fee
  load `0x559b907`, so they lie on the slot paths.

Under the opposite assumption, these become writes at an unknown frame offset, and the slot checks would fail on
them. The returned pointers are probably table entries outside the frame, but that is not shown here.

Controls the committed checks missed, which now fail (the original bytes are asserted first):

- P1: `0x559b81d movupd [rsp+0x248],xmm0` → `[rsp+0xb0]` (`0x559b822` `48`→`b0`, `0x559b823` `02`→`00`) writes
  over the amount slot. `slot_provenance` reports clobber `0x559b81d`. The `movapd` form of the same store was
  already detected;
- T4: `0x559af53 lea rdx,[rsp+0x148]` → `[rsp+0x208]` (`0x559af57` `48`→`08`, `0x559af58` `01`→`02`). The real
  `movupd [rdx],xmm0` at `0x559af60` then writes `[rsp+0x208,0x218)` over the first-user slot, on the
  `0x559acbb`→`0x559ba32` path;
- T4 with a branch: as T4, with `movupd xmm0,[rdx+0x10]` at `0x559af5b` replaced by `jmp 0x559af60` and a
  three-byte `nop`. The old straight-line scan stops at the `jmp`, while the frame flow follows it. Detected;
- P2 (flag domain): the outer's `0x54a4b76 movdqa [rsp+0x150],xmm0` → `movupd [rsp+0x100]` (`0x54a4b78` `7f`→`11`,
  `0x54a4b7b` `50`→`00`) writes over closure +0x88. `outer_constant` reports a second write to `[rsp+0x108]`.

Counts were then 11/11 flag-domain controls and 17/17 frame-slot controls ("Review correction 5" adds more).

## Review correction 5: controls name the condition they fail

An evidence review found that 8 of 10 small mutants of the slot, deposit, wrapper, body-flag and outer checks still
passed check mode, because no control exercised their conditions. It also found that the control
`0x559b1ba add rsp,0x10` → `0x18` fails the push/call/add pattern check, not the rsp-move condition its label
claimed. Both are confirmed, and the reviewer's T controls behave as described on #115.

The fix has three parts:

- `slot_paths` had one `require` for four conditions. It now has one each: the entry store dominates the read; no
  store over the slot on the paths; rsp moves only by `Vault::new`'s pushes; no address inside the slot leaves
  rsp. `wrapper_pass` separates "not overwritten" from "not read". `vault_new_deposit` separates "the bounds lie
  on every path" from "the move-core block `0x44ae3bc` is entered only from the `ja`".
- Every flag-domain and frame-slot control names the condition it targets (`expect`). `run_controls` requires that
  text in the full failure message, so a control that fails some other check is a verify failure. The records
  now keep `[label, condition, message]`. The `add rsp,0x18` control is relabelled to the pattern check it fails.
- New controls (original bytes asserted first):

| control | patch | condition it fails | mutant it kills |
|---|---|---|---|
| T1a | `0x559b501` `e8`→`ec`: `sub rax,1` → `sub rsp,1` at `0x559b4ff` | rsp moves only by `Vault::new`'s pushes | VM5 |
| T2 | `0x54a47fb` `3e`→`43`: `je 0x54a493d` → `je 0x54a4942`, skipping `mov byte [rsp+7],0` | store, pointer and closure `lea` lie on every path to the call | VM10 |
| T3 | `0x559b0ff`/`0x559b100` → `ac 00`: `je 0x559c038` → `je 0x559b1af` | every reuse of `rbp` reaches `0x559b1af` only through the reload | VM1 |
| T5 | `0x44ae3f7..fa` → `c1 ff ff ff`: `jmp 0x44ae480` → `jmp 0x44ae3bc` | `0x44ae3bc` is entered only from the `ja` past both bounds | VM3 |
| T6 | `0x55913de` `30`→`20`: `mov rax,[rsp+0x30]` → `[rsp+0x20]` in the wrapper | the closure is not read before the reload | VM8 |
| byte | `0x559aeb2` `89`→`88` with `0x559aeb5`/`6` → `b0 00`: `mov byte [rsp+0xb0],r9b` | `[rsp+0xb0]` is not written between spill and reload | VM9 |
| rbx | `0x54a45c9` `f5`→`f3`: `mov rbp,rsi` → `mov rbx,rsi` at outer+0x27 | `rbx` keeps its value from outer+0x11 to +0x119 | VM7 |

T4, from "Review correction 4", is the visible store through a frame register over a slot. It kills VM2 (frame
writes through registers ignored).

`mutants.py` applies each mutant in memory and runs check mode. The mutants are the reviewer's VM1 to VM10,
restated on the current code, and VM11, which reverts `mem_writes` to Capstone's write flag. Result: 11/11 killed.
Each is killed by the control in the table, or by the existing controls for VM4 (`lea rsi,[rsp+0x140]` →
`[rsp+0xb8]`) and VM6 (the `movaps` retargets). VM11 is killed by P2. VM7 is killed because the `rbx` control then fails "`rbx`
holds its value until the spill" instead of the condition it names. Counts are now 14/14 flag-domain controls and
21/21 frame-slot controls.

## Review correction 6: escapes come from the frame flow

A bytes review of `b010bcb269` found that "no address inside the slot leaves rsp" and the `escapes_below` lists
were syntactic. `rsp_escapes` saw only `lea r,[rsp+d]`, so a slot address derived from a register that holds a
frame address went unseen. Confirmed on #115: `0x559afa0 lea rdi,[rsp+0x140]` rewritten to
`lea rdi,[r13-0x268]; nop` (`48 8d bc 24 40 01 00 00` → `49 8d bd 98 fd ff ff 90`) passed the committed check.
`r13` = `rsp+0x320` from `0x559af14`, so `rdi` = `rsp+0xb8`, the amount slot, at the call `0x559afa8` to
`0x513a740`. The direct form `lea rdi,[rsp+0xb8]` failed.

The fix: `frame_escapes` reads the frame flow's state and lists, as `[address, carrier, frame offset]`:

- at each call, every argument register (`rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`) and pushed stack argument that
  may hold a frame address;
- at each call, the frame addresses held in frame qwords at or above the lowest frame address passed, which the
  callee can read, repeated until nothing new is reached (carrier `qword <offset>`);
- each store whose register source may hold a frame address (carrier `store`).

An unknown offset counts as any frame byte. A push of `rsp` or of a frame word now fails the flow, because it is
not tracked; none occurs in the ten FDEs. The six users of `rsp_escapes` now read `frame_escapes`: the slot paths,
the closure spills (`reg_kept`), the outer's flag byte (`outer_constant`), the wrapper's closure slot, the body's
flag byte and the outer's words.

On #115 the conclusions are unchanged:

- below the amount and vault slots only the A copy reaches a callee, now located at its call (`0x559b804` `rdx`,
  `0x559f4f4` `rdx`, `0x2c3e27a` `rsi`) instead of its `lea`;
- no frame address inside a slot reaches a callee or memory on its paths;
- in each outer, the flag byte's address reaches memory only as closure +0x88 (`0x54a4b60`, `0x54a5270`,
  `0x2bdd970`), and a callee only through that qword at the wrapper call;
- the first-user slot has 24, 24 and 18 rows below it (formerly 24, 24 and 19 `lea` sites). In inner A and B two
  rows are the frame qword `rsp+0x240`/`rsp+0x268`, which holds `rsp+0x100`/`rsp+0x1d0` at the calls
  `0x559b843`/`0x559b8b9` and `0x559f533`/`0x559f5a9`.

New control: the `lea rdi,[r13-0x268]` rewrite fails "no address inside the slot reaches a callee or memory" with
`['0x559afa8', 'rdi', '0xb8']` (22/22 frame-slot controls). New mutant VM12 drops the argument registers from
`frame_escapes`. It is killed: the outer's wrapper call no longer reaches closure +0x88, the A copy drops out of
`escapes_below`, and the new control then fails "only the A copy" instead of the condition it names.

## Implementation and comparison

Rust (MIT): [`src/vaults/src/ledger_events.rs`](../../../src/vaults/src/ledger_events.rs) now holds:

- `LedgerDelta::VaultCreate(VaultCreate { usdc, fee, vault })`: head `2^63+3`, `usdc` +0x08, `fee` +0x10, `vault`
  +0x18, written length 0x2c (`write_image` keeps the rest of the buffer, `from_image` reads it back);
- `VaultCreate::from_frame(amount, flag, vault)`: `usdc = amount as f64 / 1e6` and `fee` = `VAULT_CREATE_FEE`
  (10000.0) when the flag byte is 0, 0.0 otherwise;
- `create_sink_calls`: inner A's one recording sink call at `SITE_CREATE` (`0x559baf2`) for `[creator, vault]`;
- `create_events`: an accepted move yields the `vaultCreate` alone (no `vaultDeposit`), a rejected one nothing.

`src/vaults/tests/ledger_events_115.rs` replays this `records.json` in three tests: all 12 fee-tail runs of the
three bodies at the byte level (inner A's also through `create_sink_calls`), each reached by every flag value
whose `flag_test_runs` entry leads to that tail (all 256 values, after checking that `test_insn` is a whole-byte
zero test followed by `je`), the `2^63+1025` rounding (`0x42a0c6f7a0b5ed8e`) and the fee bits
`0x40c3880000000000`, the serializer field offsets of every run, the `Vault::new` Ok tail (the move core's delta
dropped), `create_events` for all 256 flag values, and the `vault_new_result` CFG facts. The mutants are in
`RE-010-node115-vault-ledger-events/rust_mutants.py` (ten for creation: fee ignores, inverts, or reads only the low
bit or the low seven bits of the flag, signed `usdc` conversion, `vault` at +0x10, tag `2^63+4`, users swapped in
either function, records on a rejected move).

`static.vault_new_result` (`new_result_branch` in `verify.py`) checks, for all three bodies, that `Vault::new`'s
result word is compared with 1 right after the call (`0x559b1be`, `0x559eeae`, `0x2c3dc48`) and that only the Ok
side of that `jne` reaches `0x421dc00` and the sink call (static CFG; the Err side is not run).

Controls change the real code (one to three bytes), and every control must fail its own check. 9/9 are detected:

1. inner A head `add rax,3` → `4` (`0x559ba02`);
2. inner B head `add rax,3` → `4` (`0x559f6f2`);
3. arm receiver `+0xb9b` → `+0xb9c` (`0x2c3e458`);
4. `Vault::new` Err constant `2^63+0x19` → `2^63+4` (`0x44ae5bd`): the Ok result is then treated as Err;
5. inner A flag-0 `jmp` lands on the `xorpd` (`0x559b910` `0x7c` → `0x78`): the run records fee 0.0;
6. arm flag-0 `jmp` lands on the `xorpd` (`0x2c3e288` `0x91` → `0x79`): the run records fee 0.0;
7. inner A `je` retargeted to its fall-through (`0x559b413`/`0x559b414` → 0): the CFG check sees the flag-0
   side reach the `xorpd`;
8. arm flag test made a low-bit test, `test byte [rsp+0x18],1` (`0x2c3deb3`/`0x2c3deb4` `80 7c` → `f6 44`,
   `0x2c3deb7` `00` → `01`): the flag runs send 128 values to the flag-0 side;
9. inner A `je` → `jns` (`0x559b412` `84` → `89`): the flag runs send 0..0x7f to the flag-0 side.

The original byte at each site is asserted before patching.

## Results and limitations

- Results:
  - 13 body runs (3 bodies × 2 tails × 2 amounts, and inner A with state dword 0);
  - the flag test and CFG reachability for all three bodies;
  - 768 flag-test runs (3 bodies × 256 byte values): only 0 takes the flag-0 side;
  - the flag's domain on #115 is {0} for all three bodies (census plus static reaching definition, under the
    assumptions in "Review correction 3"), so `fee` is always 10000.0 and the `xorpd` (fee 0.0) tails are
    unreachable in #115;
  - 2 `Vault::new` tails;
  - 6 serializer runs;
  - the amount, vault and first users key the tails read are the bodies' entry copies of closure +0x78, +0x70
    and +0x68, unchanged on every path to both tails (no frame store, no `rsp` move besides `Vault::new`'s
    argument pushes, no escape of the slot). `Vault::new`'s deposit is closure +0x40, passed to the move core
    only when 99,999,999 < deposit < `0x0ccccccccccccccc`. The outer loads both words from action +0x40;
  - 9/9 controls, 14/14 flag-domain controls and 22/22 frame-slot controls, each failing the condition it names
    ("Review correction 4" added P1, P2, T4 and T4 with a branch; "Review correction 5" added T1a, T2, T3, T5, T6,
    the one-byte flag store and the `rbx` rewrite; "Review correction 6" the derived slot address). `mutants.py`
    kills 12/12 weakened checks.
- Not established:
  - writes by callees through the frame addresses below the slots (`escapes_below`: one below the amount and
    vault slots in each body, 24/24/18 below the first-user slot), and writes to the outer's words between the
    outer's stores and the body's entry reads;
  - that no callee returns an address into its caller's frame (the writes this decides are listed in
    `static.frame_flow`);
  - a run from the flag test to the tails: the test and its `je` run for every byte value, but the code between
    the `je`'s successors and the tails (the charges, the lookups on the non-zero side) is linked by the static
    CFG only and is not interpreted;
  - what the flag means in the source: it is a constant 0 in all three outer functions, and the bodies compiled
    for it keep code for other values that #115 never executes;
  - who calls the three outer functions beyond their single direct callers (`0x532e9fa`, `0x532e84a`,
    `0x283b3ba`); this does not affect the constant they store;
  - that A, the first users key, is the action's creator (A is the outer's incoming `rdx` pointee, not shown to
    be a verified signer);
  - the behaviour of the drop glue `0x44e1250`/`0x44e0b60` beyond the call;
  - the consumer of the recorded rows.
- No progress gate is requested.

Next question: bound the callee writes through the frame addresses below the first-user slot. Start with
`Vault::new`'s result object. Its direct writes through `rbx` end at +0x30, and it copies 0xb8 bytes to +8
through GOT slot `0x64df508`, so the object would end below `0x210` if that slot is `memcpy`.
