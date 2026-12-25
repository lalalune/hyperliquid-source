# RE-011 #3917: members that a Bridge2 state may leave out, and who reads the second word of `r`

Questions: with which `dvpd` does a new #115 state start, and which function reads the word `a` of `r`?

- Component ID: `bridge` (#3917). The Rust changes are in `src/bridge` and `src/hl-node`.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: the commit that adds this packet.
- Claim status: the table is observed by interpreting the reader `0x30f5f90` and the writer. The two searches read code
  statically. The binary is never run.
- Scope excluded: states that are built without a file under other tracker names. No gate is requested.

## Reproduce

From the repository root, Python 3.12 with capstone and rustc 1.95.0, offline, no side effects:

```sh
python3 -B research/work-items/RE-011-i3917-bridge-absent-members/verify.py     # about 30 s
cargo +1.95.0 test --offline --manifest-path src/bridge/Cargo.toml --test absent_members_emulated
cargo +1.95.0 test --offline --manifest-path src/hl-node/Cargo.toml --lib ledger
python3 -B research/work-items/RE-011-i3917-bridge-absent-members/mutants.py    # restores the sources
(cd research/work-items/RE-011-i3917-bridge-absent-members && sha256sum -c MANIFEST.sha256)
```

## Evidence

1. [oracle.tsv](oracle.tsv): 33 MessagePack states go through the reader of #115, and the accepted ones back through its
   writer. Six members may be absent:

   | Member | Value then |
   | --- | --- |
   | `dvp`, `dvs` | empty |
   | **`dvpd`** | **10 seconds** |
   | `lfd` | none |
   | `last_pruned_deposit_block_number` | 0 |
   | `oaw` | false |

   Each of the other nine members, and each member of a tracker or of `hsc`, is refused when absent (error 6).
   [RE-008-alt-bridge-records](../RE-008-alt-bridge-records/README.md) already read the same values off the decoder. This
   run confirms them.
2. The five tracker names of a state are referenced by 40 functions: 5 readers, 5 member name visitors and 30 writers. No
   data points to them. So no function makes a Bridge2 with these names other than by reading one.
3. [receivers.tsv](receivers.tsv): 63 functions pass a pointer to Bridge2 on and 46 receive it. Only the three MessagePack
   writers of `r` (`0x293dae0`, `0x44f9bd0`, `0x5b6aa70`) read `a`. Three JSON writers pass its address on.
   With the vote itself (RE-011-i3917-bridge-reserve-vote) that makes: **`a` is stored, compared with `i` in the vote and
   written out. No other use was found.**

## Implementation and comparison

- `Bridge2State::new` starts `dvpd` with 10 seconds. It had 0, so hl-node settled a deposit in the next block.
- hl-node stores 10 seconds as zero, so the section stays zero bytes for a new state and files from before the member read
  as 10 seconds. It stores a voted zero as -1, which a vote cannot set (`0x154`). All other values are unchanged.
- The earlier format wrote a voted 10 as it is. Such a file is refused, because its zero need not mean 10 seconds.
- `new_state_has_the_values_of_absent_members`: a new state with the names and shares that a file must have encodes to the
  bytes that #115 writes after all six members were left out.
- [mutants.py](mutants.py): 8 of 8 faults in the Rust code fail a test.

## Results and limitations

- The pointer search goes through each function once in address order and follows direct calls, GOT calls and `lea`/`mov`
  of the two known offsets. A read through a copy of the exchange state or a virtual call would not show.
- No progress gate changes.

Next question: identity of the two open call targets, see [the list](../RE-011-i3917-bridge-call-targets/README.md).
