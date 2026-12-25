# RE-009 #3910 Storage dependency indirect transfers

## Scope and result

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The verifier reads the ELF as data. No captured code ran.

Which register calls, register jumps and transfers through non-RIP memory in the
Storage dependency windows have a recoverable destination? The materialized
registry provided 456 functions covering 149,060 bytes. Of these, 157 functions
contain 360 such sites. The 273-byte window at `0x23702c0` contains none.
Direct transfers and calls or jumps directly through RIP-relative memory are
outside this count.

| Classification | Scope | Sites | Evidence |
| --- | --- | ---: | --- |
| static | fixed | 136 | 134 internal GOT references and two initialized task-header drops |
| static | symbol | 23 | 21 memcpy, one memmove and one memcmp import |
| static | formatter | 14 | Local PadAdapter writer, assuming the element formatter preserves its writer |
| static | producer | 7 | Five JoinHandle methods and two snapshot callbacks on identified construction paths |
| table | local | 29 | 728 signed offsets spanning 19 registered data windows |
| dynamic | receiver | 151 | Receiver or metadata supplied at runtime |
| unresolved | | 0 | Every operand has a classified mechanism |

There are **180 static assignments** under the stated scopes. The 157
assignments to code addresses lead to 14 distinct FDE starts, each checked
against the body digest and extent of an existing node #115 registry row.
The other 23 identify imported symbols. Their runtime addresses depend on
dynamic linking. The 151 dynamic sites still have open target sets.
No new byte windows, source matches or completion credit are claimed.

## Reproduction

Run from the repository root with the verified node at
`artifacts/node/115/hl-node` and Python with Capstone 5.0.7.

```sh
p=research/work-items/RE-009-i3910-indirect-dep
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
nice -n 17 python3 -B "$p/verify.py"
nice -n 17 python3 -B "$p/verify.py" --snapshot
```

The default check loads both inline and sharded function and data rows through
`byte_progress.load_registry`. It checks the recorded cohort and reports the
current dependency count so later additions remain visible. The snapshot check
takes the pinned row list from `records.json` and repeats the ELF analysis
without consulting the registries. The verifier pins the combined dependency
and jump-table row digest. `--write` regenerates records from a registry with
that same cohort. `registry.log` records generation and default verification.
`offline.log` records the Linux replay on an existing Boat container using one
CPU at nice +17. Both logs include interpreter, decoder and tool identities.

`records.json` stores the following evidence.

- `functions` contains start, end, dependency, registry ID and body SHA-256.
- `table_windows` contains start, size, registry ID and data SHA-256.
- `target_windows` contains start, end, registry ID and body SHA-256.
- `bindings` records the producer paths, counter references and example Bytes
  descriptors. `sites` contains the source FDE, transfer PC, decoded operation,
  operands, classification, mechanism, scope, target addresses or symbols and
  reaching instructions. A table preserves the entry order including duplicates
  in `evidence.arms`. Its `targets` field is the sorted set of destinations.

## Evidence

### Reaching definitions and loads

Each dependency window must equal the actual FDE extent and hash. Capstone
must consume every byte. For each function the verifier builds predecessors
from branches, fallthrough, decoded jump tables and the LSDA landing pads of
protected calls. It removes unreachable padding and walks all predecessors
backwards to the nearest writer on each path. Aliases of general registers
count as writes. A SysV call clobbers the volatile registers. Direct writes
to the stack are checked byte by byte for the tracked eight-byte fields.
The analysis assumes normal entry at the FDE start, valid Rust values,
the recorded SysV conventions and ordinary stack and task ownership rules.
It does not model arbitrary alias writes or register corruption.

At 157 transfers every reaching register load names the same GOT slot per
site. A relative relocation must point to a text FDE start. A GLOB_DAT
relocation must identify a symbol with zero addend. The largest group is 94
sites using `0x64df4a0` to reach `0x635de30`. A conflicting register source
fails verification.

### Local branches

The 29 jump sites compute a RIP-derived base plus a sign-extended 32-bit
offset scaled by the index. All 728 cells, 2,912 bytes, exactly partition 19
registered `.rodata` windows. All 195 distinct destinations are instruction
boundaries inside the corresponding FDE. For 23 tables a local unsigned
compare and branch determines the length. The remaining six use the
registered extents and the recorded selector instructions. The task selector
at `0x2b2bed5` combines either a masked bit or a condition bit ORed with 2.
The two 225-entry marker tables, a four-entry field table and the two error
tables assume valid Rust discriminants. The partition says nothing about
whether every entry is exercised.

### Concrete method paths

- In seven formatting functions the two local write calls load `[rsp+0x20]`.
  Their reaching stores use `lea` of `0x64078f8`. The relative relocation at
  `0x6407910` selects `0x1686bd0`. These 14 sites assume the intervening
  element-formatting call preserves the initialized writer. The other writer
  receivers come from function arguments.
- The point and range spawners at `0x2b3ddb0` and `0x2b3daa0` initialize
  `[rsp+0x90]` with `0x6449510` and `0x64494c0` respectively. Each allocates a
  cell and copies from `rsp+0x80` into it, giving the immutable table at
  header offset 16. The copy dominates the return and both slow-drop sites
  per factory. Only the point factory belongs to this dependency cohort.
  Its two local calls reach `0x2b1cbc0`.
- The reader futures `0x2a191e0` and `0x2a0acc0` store the returned handles
  at offsets `0x98` and `0xa8`. The verifier follows their pending tags,
  outer cleanup receivers and nested cleanup offsets. On those producers
  the two point cleanup transfers reach `0x2b1cbc0` and both range transfers
  reach `0x2b183b0`. The point JoinHandle poll at `0x2e4b46d` selects
  `0x2b16f30` via slot 24. The names follow the
  [point task evidence](../RE-009-i3910-task-link/README.md).
- Both snapshot drivers `0x273bb10` and `0x273bd20` put `0x2785d10` into
  R10 and push it before two more arguments. The resulting entry stack
  offset 24 becomes `[rsp+0x2f0]` in `0x22b6490` and `0x22b7d50`. All six
  direct calls into `0x22b6070` pass that word in RCX. The converter takes
  the address of the saved word and stores it at closure offset 32.
  The fold at `0x2702d20` spills that pointer to `[rsp+0x18]` and dereferences
  it at both `0x2702da6` and `0x2702e2b`. The direct xref scan checks
  decoded E8/E9 instructions. The proof covers these producers and makes
  no assumption that a global scan found every possible indirect caller.

### Open dispatches

| Mechanism | Sites | Evidence and limit |
| --- | ---: | --- |
| Bytes drop | 92 | Vtable, buffer, length and data at offsets 0, 8, 16 and 24. Slot 32 depends on ownership. |
| Formatting writer | 43 | Metadata from the supplied writer selects slot 24, including 12 tail jumps. |
| Error drop | 8 | Receiver supplied by an error or slot value, followed by slot zero. |
| Panic payload drop | 4 | Loaded destructor pointer tested for null before use. |
| Trait method | 2 | Rayon item pair supplies data and metadata to slots 24 and 32. |
| Waker drop | 2 | An optional trailer holds the callback table and data pointer. |

The Bytes examples in `bindings` take all reaching RAX definitions at three
descriptor stores. They admit four distinct callback tables, including two
loaded via GOT references. These examples explain why the observed slot
alone does not identify a unique drop implementation. The evidence leaves
the target array empty for each dynamic receiver.

### The two panic-counter loads

At `0x2b2c3c3` and `0x2b2c49f` in the point task poll, the GOT slot
`0x64dfe90` resolves to `0x6500090` in SHT_NOBITS `.bss`. Both paths issue
a locked decrement through that address, decrement the TLS count at
`fs:-0x460` and clear the byte at `fs:-0x458`. The same sequence occurs
in range poll and cancellation after the same `0x5bb19f0` cleanup helper.
These data accesses support the GLOBAL_PANIC_COUNT interpretation from
the task evidence. The callback at `0x2b2c3f1` instead uses the nullable
destructor loaded from returned RDX metadata. No initial counter bytes or
runtime value are inferred.

## Controls and remaining limits

Both replays reject 13 changes. Seven alter the asserted records and six
exercise the underlying checks for conflicting loads, data used as code,
a file read of `.bss`, a shifted counter, a nameless import and a shortened
data window. The logs retain the individual rejection reasons.

This packet concerns immediate transfer identity and local control flow.
Dynamic receiver targets, loader choices, transitive reachability, whole-ELF
placement, runtime behavior and the full Storage acceptance gates remain
separate questions.
