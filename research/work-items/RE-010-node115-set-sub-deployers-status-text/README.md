# RE-010 #3920: What text does #115 give each raw 11 (`setSubDeployers`) error, and is the 0x158 word at result +0x28 read?

- Component ID: `dex-registry` (issue #3920).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `2304df73e9fc3c0ad5b71739443c7402ad3daa21`. No reference
  source was used.
- Claim status:
  - Observation: the anchors, FDE extents, relocations and table entries in
    [`validation.txt`](validation.txt), and the records in [`messages.tsv`](messages.tsv). Each record
    runs the deploy dispatcher `0x2c47660` on one raw 11 error vector of
    `RE-010-node115-set-sub-deployers-action`. It then runs the message wrapper `0x25f77a0` and the drop
    `0x2df6730` on a copy of result `+0x10..+0x80`, all in `tools/x86_115.py`. The interpreter only
    reads the ELF; the captured node is never executed.
  - Inference: that tag 344 (0x158) is a field-less variant whose payload words are left over from
    registers (see "The word at +0x28"). Role names such as "drop" and "message wrapper" are also
    inferred.
  - Open: the register-level route of the dispatcher's out pointer through the adapter `0x29467e0`
    for raw 11. Its arms move `r13`, `rbx` and `[rsp]` around before the call at `0x294767d`. The
    route from `0x2c70fe0` down to `0x29467e0` is checked below. Closed by
    [`RE-010-node115-set-sub-deployers-adapter`](../RE-010-node115-set-sub-deployers-adapter/README.md):
    arm 11 saves `r13` at `[rsp]` (`0x2946b1b`), restores it (`0x2946bda`) and joins past
    `mov r13, rbx`, so the dispatcher's `rdi` is the adapter's own.
  - `SetSubDeployersActionError::message` is independently written and only compared with
    `messages.tsv`.
- Scope included: the 22 error records of the action packet (statuses 0x158, 0x156, 0xf3, 0x178,
  0xf0). For each, the wrapper path that the exchange consumer `0x2c70fe0` takes (`edx = 0`) and the
  drop it calls next.
- Scope excluded: other consumers of the dispatcher result, the wrapper's `edx = 1` logging branch
  and its `Unexpected error (code=..)` arm `0x25f78c0` (no raw 11 status reaches it), the success
  path, and any progress gate.

## Answer

Status 0x158 is tag 344 of the action-error enum displayed by `0x46ef710`
(`action-wire-error-display-115`, row 344). Its Display arm `0x46f1f2d` is seven instructions that
write the static text at `0x7ddd64` (`mov edx, 0x14`), `Invalid input length`. Both 0x158
rejections of raw 11 produce this text: the 101-byte name and the 101 items.

| status (+0x10) | wrapper arm (table `0x5f0510`) | Display arm (table `0x7d8c1c`) | text | copy bytes read |
| --- | --- | --- | --- | --- |
| 0x158 (tag 344) | `0x25f783a` | `0x46f1f2d` | `Invalid input length` | +0..+1 (the tag) |
| 0x156 (tag 342) | `0x25f783a` | `0x46f0d64` | `Invalid perp DEX` | +0..+1 |
| 0xf3 (tag 243) | `0x25f783a` | `0x46f1eb9` | `Invalid perp deployer` | +0..+1 |
| 0x178 (tag 376) | `0x25f783a` | `0x46f1646` | `Perp DEX disabled` | +0..+1 |
| 0xf0 (tag 240) | `0x25f77c7` | `0x46f0a02` | `Error deploying perp: ` + the apply step's message | wrapper +0x10..+0x1f, drop +0x8..+0x17 |

For 0xf0 the template interpreter `0x1680500` calls `<&String as Display>` `0x44dbf70` on copy +8.
That reads the String's pointer and length at copy +0x10 and +0x18 (result +0x20 and +0x28). The
drop frees the String's capacity at copy +8 (35 or 22 bytes).

## The word at +0x28

For the four static statuses neither the wrapper (with the Display and `write_str` it reaches) nor
the drop reads any byte of the copy beyond the u16 tag. The drop sends 0x158 past both range
tables (`cmp eax, 0x15f` at `0x2df676c`; `tag - 0xf0 = 0x68 > 0x19` at `0x2df6778`) to the
epilogue `0x2df68cf`, which only returns (`ret` at `0x2df68d6`). Writing 0, all ones or `0x4142434445464748` at copy +0x18 (result +0x28) leaves
the text unchanged, and nothing reads that word: 3/3 for each of the seven 0x158 records.

The value left there depends on how the error was raised:

- the raw 11 body leaves the item count (`mov [rbp+0x28], r14` at `0x2c48a05`);
- the payload arm's join `0x2c48472` leaves R12, the raw tag (11);
- `0x2c4fcd0` (another 100-byte bound) stores RDX, its argument pointer, at tag +8 (`0x2c4fdb8`);
- the `setOpenInterestCaps` coin bound `0x2c4f4c3` stores a stack address at tag +8 (`0x2c4f4e3`);
- for the 0x156 records the word is `0xa5a5a5a5a5a5a5a5`, the interpreter's fill for registers
  and stack that no code has defined.

Inference: tag 344 has no field, and the word is whatever register the code path happened to use.
`SetSubDeployersActionError::TooManyItems` keeps its count for the oracle comparison, but the count
is not part of any text.

## Consumer and call path

`validation.txt` decodes these instructions:

- **Consumer `0x2c70fe0`:** calls `0x2c69220` with its out pointer at `[rsp+0xe0]` (`0x2c71076`) and
  tests byte +0 for 0xf (`0x2c7107b`). It copies out `+0x10..+0x80` to `[rsp+0x50]`
  (`0x2c710b9..0x2c710eb`), calls `0x25f77a0(String, &copy, 0)` (`0x2c710fc`) and then `0x2df6730(&copy)`
  (`0x2c7111f`).
- **`0x2c69220`:** passes its `rdi` (rbx) to `0x2bda7c0` (`0x2c69744`) and returns it.
- **`0x2bda7c0`:** calls `0x2c1c680` into `[rsp]` (`0x2bdb134`) and copies the 0x80 bytes to its `rdi`
  (`0x2bdb1d8..0x2bdb1f7`).
- **`0x2c1c680`:** passes its `rdi` to `0x29467e0` (`0x2c1c9e1`) and returns. Its own errors use the
  same layout: byte 0xf at +0 and the u16 at +0x10 (`0x2c1ca4b`, `0x2c1ca4f`).
- **`0x29467e0`:** calls the dispatcher at `0x294767d` and returns `r13`.

## Negative controls

- **Code and data:** both controls change all 7 records with status 0x158.
  - Display arm length `0x14` → `0x13` (`0x46f1f40`) gives `Invalid input lengt`.
  - Display table entry 0x158 pointed at tag 0x157's arm `0x46f1fba` gives `Invalid bytes`. The
    interpreter patches instruction fetches only, so this entry is overridden as data.
- **Payload word:** the 3 substitute words above.
- **Read tracking:** the 0xf0 records show reads beyond the tag, so read tracking works.
- **Digest:** `verify.py` refuses an input with another digest.
- **Rust:** `replay.sh` changes the 0x158 text in a scratch copy of `registry.rs`. The replay fails.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-set-sub-deployers-status-text/verify.py
sh research/work-items/RE-010-node115-set-sub-deployers-status-text/replay.sh
```

`verify.py` imports the action packet's `verify.py`, which imports the insert packet. So both
re-check their FDE extents and digests. `validation.txt` is the output of `replay.sh`.

## Implementation and comparison

`src/dex-registry/src/registry.rs` adds `SetSubDeployersActionError::message()`. It returns the
four static texts by tag. For an apply-step error it returns `Error deploying perp: {message}`, or
the tag-0xf3 text for the Main row. `src/dex-registry/tests/set_sub_deployers_action_emulated.rs`
now checks every error record of `oracle.tsv` against `messages.tsv`: 22 texts, with matching
statuses.

## Results and limitations

- 22/22 texts match #115. 9 consumer-side bodies run beside the dispatcher's 30, and both code/data
  controls and the Rust mutation are detected.
- Only the consumer `0x2c70fe0` is checked. Another consumer could read the word, although the
  Display and the drop do not.
- `write_str` and the template interpreter run from their own bytes. The allocator and `memcpy` are
  the insert packet's models.
- **Next question:** how does the adapter `0x29467e0` build the raw 11 action image (tag 11, name at
  +8, items at +0x20) from its input? Emulate its raw 11 arm from the entry, and confirm that the
  dispatcher's out pointer is its own `rdi`. Answered in
  [`RE-010-node115-set-sub-deployers-adapter`](../RE-010-node115-set-sub-deployers-adapter/README.md):
  arm 11 (`0x5fe548[11]` = `0x2946ad2`) clones the value's name (+0x10, +0x18) and items (+0x28,
  +0x30) into fresh buffers with capacity = length and writes tag 11 as an immediate.
