# RE-008: what does node #115 hold in the staking state's global last-change time before the first signer or IP change?

- Component ID: `staking` (issue #3928), crate `src/node115-staking`. This answers the open question left by
  [RE-008-node115-profile-clock-deadline-execution](../RE-008-node115-profile-clock-deadline-execution/README.md):
  the global clock in `0x3c3d480` reads its last-change time at state `+0x350..+0x35c` with no presence test, while
  the model stores `last_global_signer_or_ip_change: Option<JailingTime>` and skips the global check on `None`.
- Target: node #115 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The imported `Image` checks size and digest.
- Claim status: instruction bytes, FDE extents, jump-table entries, string bytes, binary64 constants and reaching
  definitions of registers, flags and stack slots on the FDE CFG are observations. "Staking state", "deserializer",
  "map form" and "sequence form", and the roles of `lsc` (global last change), `gms` (global cooldown) and `vms`
  (per-validator cooldown) are inferred from the offsets their values reach and from the model's existing mapping of
  `+0x340`/`+0x348`. The binary was not executed.
- Reused code: the FDE CFG, `reaching_defs`, `writes` and the register-name normaliser come from
  [RE-008-node115-apply-block-height-order/verify.py](../RE-008-node115-apply-block-height-order/verify.py), which
  imports `Image` from [RE-008-node115-link-staking-second-write-exits/verify.py](../RE-008-node115-link-staking-second-write-exits/verify.py).
  This packet adds jump-table edges, entry-relative stack offsets and stack-slot definitions.

## Answer

A real time, never absent. State `+0x350..+0x35c` is a chrono `NaiveDateTime` (date `i32` at `+0x350`, seconds and
nanoseconds at `+0x354`/`+0x358`) under the serde key `lsc`. Every #115 deserializer of the state writes it as
`lsc.unwrap_or_default()`: the parsed time when the key is present, `1970-01-01T00:00:00` when it is absent. In
`0x182ac30` nothing but that selection reads the key's local, so an absent key is not an error. `0x3c3d480` reads the
field unconditionally to compute the global deadline and, after a successful signer or IP change, stores `now` there.

So the model's `None` should be `1970-01-01T00:00:00`, which is `JailingTime::new(719_163, 0, 0)` in the model's day
count, the value it already gives the per-validator row at registration. The two agree while the epoch plus the global
cooldown is not later than `now`. They differ when the global cooldown is longer than the time since 1970: #115 then
refuses every signer or IP change with `0x136` until `1970 + cooldown`; the `None` model allowed the first change.

### 1. Keys and offsets (`0x182ac30`)

The deserializer's duplicate-field arms name the keys. Each arm tests its local, branches to an error block that loads
the name with an immediate length of 3, and otherwise parses the value into the local that the final stores read:

| Key | Name bytes | Arm (test, error block) | Arm store | State field |
| --- | --- | --- | --- | --- |
| `lsc` | `0x5c9ed9` | `0x182bc5d` `cmp dword [rsp+0x1ec], 0` → `0x182e2ef` | `0x182bc99` (date), `0x182bca5` (time) | `+0x350` date, `+0x354` time |
| `gms` | `0x5c9edc` | `0x182b3f0` → `0x182e1af` | `0x182b420` (binary64) | `+0x340` |
| `vms` | `0x5c9edf` | `0x182b3a8` → `0x182e7cb` | `0x182b3d8` (binary64) | `+0x348` |

The `lsc` local is an `Option<NaiveDateTime>` whose `None` is a zero date: chrono 0.4.38 stores the date as a
`NonZeroI32`, the arm's duplicate test is `date != 0`, and the local starts at 0 (`0x182ad81`). Its only other
accesses are the arm's store `0x182bc99` and the final load `0x182f061`; no path tests it for a missing key.

When `gms` or `vms` is absent, `0x182ac30` stores a binary64 constant into the arm's slot (guards `0x182c34a`,
`0x182c369`): `gms` defaults to 86,400.0 s (`0x459ac0`) and `vms` to 864,000.0 s (`0x4599f8`).

### 2. The default when `lsc` is absent (all seven writers)

Of the 291 functions whose code holds the immediate `0xf6401a`, exactly seven store a dword at `+0x350` and a qword
at `+0x354` through one base register. Each also stores `+0x340` and `+0x348` (binary64) and the byte `+0x35c` through
that register, so all seven build the same structure. `0xf6401a` is chrono's packed date for 1970-01-01:
`1970 << 13 | 1 << 4 | 0o12`, where `0o12` is chrono's year flag D for a common year that starts on a Thursday.

In each writer, the reaching definitions on the FDE CFG (jump tables resolved) lead from the two stores back to two
conditional moves that read the flags of one `test` of the parsed date:

| Writer | Form | Test | Date: `cmovne` keeps the epoch unless the date is nonzero | Time: default zero |
| --- | --- | --- | --- | --- |
| `0x182ac30` | map | `0x182f068` | `0x182f06a` epoch, `0x182f070` | `0x182f07c` `cmove r13, rax`, `rax` from `0x182ef84` `xor` |
| `0x2fb0a00` | map | `0x2fb4f7c` | `0x2fb4f7e`, `0x2fb4f84` | `0x2fb4f90` `cmove`, `0x2fb4e98` `xor` |
| `0x48045b0` | map | `0x48089e8` | `0x48089ea`, `0x48089f0` | `0x48089fc` `cmove`, `0x4808904` `xor` |
| `0x1d793e0` | map | `0x1d7e340` | `0x1d7e342`, `0x1d7e347` | `0x1d7e352` `cmove`, `0x1d7e291` `xor`, spilled at `[rsp+0x2b8]` |
| `0x3ef45b0` | map | `0x3ef8cb3` | `0x3ef8cb5`, `0x3ef8cbb` | `0x3ef8cc7` `cmove`, `0x3ef8bf3` `xor`, spilled at `[rsp+0x288]` |
| `0x1830030` | sequence | `0x1831170` | `0x1831180`, `0x1831185`, spilled at `[rsp+0x8c]` | `0x1831172` `cmovne` from `0x183116e` `xor` |
| `0x2fb5e50` | sequence | `0x2fb6f90` | `0x2fb6fa0`, `0x2fb6fa5`, spilled at `[rsp+0x8c]` | `0x2fb6f92` `cmovne` from `0x2fb6f8e` `xor` |

So `+0x350 = date != 0 ? date : 0xf6401a` and `+0x354 = date != 0 ? time : 0`. The test reads the date loaded from the
local (map form) or from the element `next_element` returned (sequence form). [records.json](records.json) lists each
chain.

### 3. The reader and the success writer in `0x3c3d480`

- The only accesses to `+0x349..+0x35f` in `0x3c3d480` are the loads `0x3c3ebb9` (`+0x358`) and `0x3c3ebc3` (`+0x350`)
  through `rcx = [rsp+0x10]` (`0x3c3ebb4`). No branch lies between them and the deadline call `0x3c3ebe4`.
- After a successful change, `0x3c3ec36..0x3c3ec5f` sets `rax = [rsp+0x10] + 0x350` and copies the 12 bytes at
  `rdx = [rsp+0x168]` (`now`, the value both deadline comparisons read) into `+0x350` and `+0x358`. The state pointer
  is the same stack slot the reader uses.

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7):

```
python3 research/work-items/RE-008-node115-profile-clock-global-default/verify.py
```

It recomputes every fact, compares the result with [records.json](records.json) and runs the controls. Run time is
about 16 s; peak RSS is about 1.8 GB. `--write` regenerates `records.json`. [offline.log](offline.log) records the run.

## Controls

Each control mutates target bytes in memory and must be rejected by the check named here, which `records.json`
records. `verify.py` also fails if a named check has no control. The epoch decode is arithmetic on the constant and has
no byte control.

| Control | Rejected by |
| --- | --- |
| `+0x350` store at `0x182f41e` moved to `+0x360` (a writer drops out) | `census` |
| `+0x340` store at `0x4808d81` moved to `+0x330` (shape) | `census` |
| first entry of the table at `0x4ab8e8` shifted by one byte | `jump_tables` |
| `cmovne r14d, ecx` at `0x182f070` turned into `cmove` | `date_selector` |
| `mov ebp, 0xf6401a` at `0x1d7e342` turned into `mov ebx, 0xf6401a` | `date_selector` |
| `xor eax, eax` at `0x182ef84` turned into `xor eax, ebx` | `time_selector` |
| `xor ecx, ecx` at `0x183116e` turned into `xor ecx, ebx` | `time_selector` |
| `test ecx, ecx` at `0x182f068` turned into `test eax, eax` | `flags_pairing` |
| length of the `lsc` name at `0x182e2fe` 3 -> 4 | `names` |
| `mov [rsp+0xe8], rcx` at `0x182efb2` turned into a store to the `lsc` local `[rsp+0x1ec]` | `lsc_local` |
| `gms` default guard at `0x182c34a` tests `[rsp+0x48]` | `cooldown_defaults` |
| reader load at `0x3c3ebc3` moved to `+0x360` | `reader` |
| `test eax, eax; je` planted at `0x3c3ebca`, before the deadline call | `reader` |
| success store at `0x3c3ec5f` NOPed | `success_writer` |
| one ELF byte flipped | SHA-256 |

## Limitations and next step

- Writers that store `+0x350` without the epoch immediate are not enumerated beyond `0x3c3d480`, for example moves or
  clones of the whole state.
- Stack-slot definitions count every rsp-relative store at a known entry-relative offset. They assume callees do not
  write the deserializers' locals through escaped pointers.
- Jump tables are read from index 0 until an entry leaves the FDE or reaches the next table of the function. On the
  resulting CFG, the table base register has only its `lea` as a definition.
- Which deserializer serves which input (snapshot file, network message, JSON) is not established. All seven agree.
- The byte at `+0x35c` and the other fields of the structure are not mapped here.
- Next bounded step: use the `gms`/`vms` defaults (86,400 s global, 864,000 s per validator) wherever the model
  imports a state that lacks those keys, and check whether any #115 path writes the cooldowns other than the
  deserializers.
