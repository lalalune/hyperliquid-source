# RE-015: every initializer, static reference and tag source of the node #115 chain address-set selectors

The chain tag byte selects one of five lazily built address sets through two selector entries.
This packet closes the static side of that selection on node #115. It covers both entries, all five
statics with their initializers and exact contents, every direct code reference in FDE-covered `.text`,
the source of the tag byte at all 28 selector calls, and the serde type of the main tag field. No code
path stores into the statics, so their contents have no runtime override. The tag itself is runtime data.

- Component ID: `constants` (Global configuration, #3909); task `RE-015`. This continues
  `RE-001-node115-chain-dispatch-globals`, `RE-001-node115-chain-set-initialization` and
  `RE-001-node115-tag3-consumer-handoff`. It reuses the tag naming of `RE-015-chain-codec-115` and
  `RE-012-cli-config-115` without re-deriving it.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
- Source commit / reference commit: repository main `5a38b9ea5` when the records were generated. No
  inferred reference source was read or copied. No #94 material is used.
- Claim status: **observation**: FDE extents, decoded instructions, jump-table words, `.rela.dyn`
  RELATIVE addends, file-backed `.data`/`.rodata` bytes, the complete displacement census and the
  initializer key sequences. **Inference**: std `LazyLock`/`Once` roles, set-union semantics of the
  helper calls, the serde roles of the `enum Chain` objects, and the chain names of the tags.
  **Unresolved**: what each consumer does with membership, the callers' outer struct types, and the
  dataflow from the CLI `--chain` value to the state field.
- Scope included and excluded: included are selector entries `0x46f3fc0` and `0x46f40b0`, five statics
  at `0x64fdb30..0x64fdbd0`, initializers `0x46e7ec0`, `0x46e7ff0`, `0x46e83c0`, `0x46e87c0` and
  `0x46e8b90`, every direct reference to the two GOT slots, the entries, the statics and the `.rodata`
  key table, and the tag-byte source at each call. Excluded are the internals of the insertion helpers
  (`0x37090e0`, `0x370bed0`), clone/collect helpers (`0x391c6a0`, `0x451de70`) and `Once::call`
  (`0x5c87d50`), plus consumer policies after the set lookup and indirect or computed references. No
  progress gate is requested.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3, Capstone 5.0.7 and the hydrated LFS
artifact:

```sh
python3 research/work-items/RE-015-node115-chain-set-selectors/verify.py           # regenerate and compare
python3 research/work-items/RE-015-node115-chain-set-selectors/verify.py --write   # rewrite records.json
(cd research/work-items/RE-015-node115-chain-set-selectors && sha256sum -c MANIFEST.sha256)
(cd src/l1-shared && cargo +1.95.0 test --offline --locked)                     # Rust sets vs records.json
```

The verifier authenticates the full SHA-256 before it parses anything. It reads only the captured file
and never executes or emulates it. It uses `tools/elf_index.py` for sections and `tools/fde_extents.py`
for the 135,313 FDE extents, which have no overlaps, so each address has at most one containing FDE.
The reference census is a pure-stdlib scan of every `.text` dword: it keeps each position whose signed
value plus `position + 4` lands within 8 bytes of a target range. Every candidate's containing FDE is
then decoded linearly with Capstone. A reference counts only when a decoded instruction's RIP-relative
operand or direct branch target falls in the range. The verifier fails if any candidate lacks an FDE or
lies outside every decoded instruction, if a count changes, or if any of 128 normalized instruction facts
differs. It also fails if a corruption control is accepted. A run takes 11 to 15 s on the shared 16-vCPU box. `offline.log` holds
the observed runs, including one with `PYTHONHASHSEED=7 TZ=UTC`.

## Evidence

Coordinates are ELF virtual addresses. File offsets: `.text` VA − `0x1000`, `.rodata` VA,
`.data.rel.ro`/`.got` VA − `0x2000`, `.data` VA − `0x3000`.

**Selector A `0x46f3fc0` (FDE `[0x46f3fc0,0x46f40b0)`, 240 bytes).** `movzx eax, dil` indexes the signed
table at `0x7d92d4` with no range check. Tag 0 goes to `0x46f401e`, tag 1 to `0x46f3fd9`, tag 2 to
`0x46f4007` and tag 3 to `0x46f3ff0`. Tags 1, 2 and 3 test state dwords `0x64fdb68`, `0x64fdb88` and
`0x64fdb48`. A zero state returns payloads `0x64fdb50`, `0x64fdb70` and `0x64fdb30`. A nonzero state
first calls `Once::call` through `0x64df9f0` with `esi = 1`. Tag 0 calls `0x1680e80` (GOT `0x64df6b8`)
with `rdi = 0x7de6a6`, `esi = 0x1b` and Location `0x6493830`. The Location is `l1/src/chain_ext.rs:109:29`
(RELATIVE file pointer `0x433c3d`, length 19). `0x1b` is `13 << 1 | 1`, and the 13 bytes at `0x7de6a6`
are `invalid chain`. The verifier confirms this encoding on two unrelated calls to the same function:
`0x141e297` passes `0x23` for `capacity overflow`, and `0x14268d6` passes `0x33` for
`attempt to divide by zero`. A survey of 2,110 such calls found odd `esi` in every case (transient,
not part of the verifier).

**Selector B `0x46f40b0` (FDE `[0x46f40b0,0x46f411d)`, 109 bytes).** It compares `dil` with 3. Tag 3
returns static `0x64fdb90` (state `0x64fdba8`), after `Once::call` when that state is nonzero. Every
other tag runs `movzx edi, dil; jmp qword ptr [0x64e5be8]`, a tail call into A.

**Entry relocations.** Exactly one `.rela.dyn` entry has addend `0x46f3fc0`: the RELATIVE slot
`0x64e5be8`. Exactly one has addend `0x46f40b0`: slot `0x64e7e80`. Neither entry has a direct rel32
reference.

**Statics.** Each statics row below is a 32-byte object in `.data`. Its file bytes are 24 zero bytes,
the dword 3 and 4 zero bytes. The only relocation is a RELATIVE one at the payload's first qword, and it
points to the initializer.

| Payload | State | Initializer (FDE) | Selected by | Exact contents (20-byte keys) |
| --- | --- | --- | --- | --- |
| `0x64fdb50` | `0x64fdb68` | `0x46e7ff0` (968 B) | A tag 1 | `7db9972a…6599`, `a40cf273…d979`, `a89a7f8a…1762`, `f027b2ab…f849` |
| `0x64fdb70` | `0x64fdb88` | `0x46e87c0` (968 B) | A tag 2 | `172054cf…30b3`, `3c83a5ca…1a76`, `4dbf394d…aef4`, `946bf313…5b21` |
| `0x64fdb30` | `0x64fdb48` | `0x46e83c0` (968 B) | A tag 3 | `5ac99df6…b487`, `80f0cd23…384d`, `a82fe73b…62ad`, `df35aee8…51e8` |
| `0x64fdb90` | `0x64fdba8` | `0x46e7ec0` (277 B) | B tag 3 and five inlined copies | tag-3 set plus `66be52ec79f829cc88e5778a255e2cb9492798fd` |
| `0x64fdbb0` | `0x64fdbc8` | `0x46e8b90` (1,335 B) | inline gate `byte [rbx+0x72] == 3` | `5795ab6e71ecbefa255fc4728cc34893ba992d44` plus the tag-3 set |

`records.json` holds the full keys. The tag 1, 2 and 3 initializers each insert their first key from
three immediates through `0x37090e0`. Each later key is first searched for in the tree by a 20-byte
`memcmp` (GOT `0x64dfb50`) against the `.rodata` copy at `0x7db85a`, `0x7db896` or `0x7db81e` plus
20·i. It is then inserted from immediates. The verifier checks that the inserted and searched
sequences match. `0x46e8b90` inserts its own first key, then searches `0x7db80a..0x7db846` and inserts
the four tag-3 keys through a second helper, `0x370bed0`. `0x46e7ec0` forces static `0x64fdb30`. If its
length qword `0x64fdb40` is nonzero, it clones the tree (root `0x64fdb30`, height `0x64fdb38`) through
`0x391c6a0`. It then writes `Some` (byte 1 at `rsp+0x58`) plus the key built from the 16 `.rodata`
bytes at `0x7db8d2` and the immediate `0xfd982749`, and passes the iterator pair to `0x451de70`. The
.rodata table `0x7db80a..0x7db8e6` is referenced exactly 14 times, all inside the five initializers.
The tag-1/2/3 values equal the existing constants in `src/l1-shared/src/chain_ext.rs`.

The once descriptor is the same in A, B and `0x46e7ec0`: closure vtable `0x6493680` (null drop, size 8,
align 8, `call_once` `0x46e7e30`, `call_mut` `0x46dc4d0`) and Location
`/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs:219:20`.

**Reference census.** These counts cover direct references in FDE-covered `.text`. No candidate falls
outside an FDE or a decoded instruction.

| Target | Candidates / FDEs decoded | Confirmed references |
| --- | --- | --- |
| entry `0x46f3fc0`, entry `0x46f40b0` | 2/2, 1/1 | 0 and 0 |
| slot `0x64e5be8` | 87/76 | 25: 24 calls plus B's tail jump |
| slot `0x64e7e80` | 14/7 | 3 calls: `0x2c68da5`, `0x55f3f45`, `0x55f42bd` |
| statics `[0x64fdb30,0x64fdbd0)` | 64/16 | 55: 33 `lea`, 20 loads, 2 `cmp`, **0 stores** |
| `.rodata` keys `[0x7db80a,0x7db8e6)` | 818/754 | 14, all in the five initializers |
| `enum Chain` text `0x482104` | 6/6 | 2: `0x46ddb5b`, `0x57d1bbb` |

The static references split cleanly by owner. The three tag statics are referenced only by A and
`0x46e7ec0`. B's static `0x64fdb90` is referenced only by B and four FDEs that hold five inlined copies
of B's test. The gated static `0x64fdbb0` is referenced only by two twin FDEs. The inlined copies are at
`0x2cbfd74` (`al` comes from `[r13+0xb9a]`), `0x3c35a2e` (`sil`), `0x3c377c7` (`sil`), and `0x4224b4e`
and `0x4224ca0` (`bpl`). Each compares the tag with 3, takes static `0x64fdb90` when it is equal, and
otherwise calls through `0x64e5be8`. In both twins, `[0x2aeaef0,0x2af0654)` and `[0x2cb6500,0x2cbbbdf)`,
the gated read follows `cmp byte ptr [rbx + 0x72], 3; jne`. On that path the set is iterated through
`0x2387b20` (`0x2aeb9b3`, `0x2cb6fd3`). In the first twin, each entry is compared with a 20-byte stack key.

**Tag sources of the 28 selector calls.** Each source is the nearest definition of `edi` within the call's
basic block, following register moves and one pointer `lea`.

| Source | Calls |
| --- | --- |
| byte field `+0xb9a` | 10: `0x24b7c2b`, `0x2a1dd8d`, `0x2ade2e4`, `0x2b421fb`, `0x2c75c73`, `0x2cc2ebf`, `0x4fb89cd`, `0x560ce53`, `0x2c68da5`, `0x55f3f45` |
| byte field `+0x170a` | 5: `0x4fb7b9d`, `0x4fc3ee6`, `0x4fc3fe7`, `0x560c0d3`, `0x55f42bd` |
| byte field `+0x556` (via `lea rax, [rbx+0x556]`) | 2: `0x2af11ca`, `0x2cbc89f` |
| stack byte | 2: `0x3c3cc04` (`[rsp+0x88]`), `0x5b2ac20` (`[rsp+0xe]`, after `call 0x543d120`) |
| register at a block entry | 8: the five inlined-B fallbacks, B's tail jump `0x46f40cc`, `0x3c3a634` (`bl`), `0x3c3c5ab` (`bpl`) |
| incoming register | 1: `0x3c3a776` (`edx`) |

In the twin bodies `[0x2a1dd50,0x2a1eb71)` and `[0x4fb7b60,0x4fb8981)`, the entry gate byte and the tag
byte both differ by `0xb70` (`+0x42ad`/`+0x4e1d` and `+0xb9a`/`+0x170a`). This suggests the same inner
field at two outer offsets (inference).

**Type of the tag field `+0xb9a`.** The displacement census found 341 candidates in 245 FDEs. The only
direct byte store at `+0xb9a` is `0x2fc32ad`, `mov byte ptr [rbx + 0xb9a], al`, in FDE
`[0x2fc21d0,0x2fc35b6)`. There are no direct byte stores at `+0x170a` (165 candidates). The store at
`0x2fc32ad` writes the byte that `0x2fc288d` saved from `[rsp+0x331]`. That byte is accepted only when
`call 0x467f840` returns 9 at `[rsp+0x330]`. `0x467f840` gets the raw input byte. It stores 1 at
`rsp+0x38` and the zero-extended byte at `rsp+0x40`, then calls `0x3046740` with the template at
`0x44f07a` (`\x0einvalid type: \xc0\x0b, expected \xc0\x00`). The expected-object vtable `0x6491330`
has its `+0x18` RELATIVE slot at `0x46ddb50`, which writes the 10 bytes `enum Chain` from `0x482104`.
The likely reading (inference): this is serde's `invalid_type(Unexpected::Unsigned(byte), &visitor)`,
and serde derive emits `enum Chain` as the expecting text of `Chain`'s enum visitor. So the main tag
field is the serde `Chain` field. The writer found is an integer-element sequence visitor whose `Chain`
element can only produce that error. Any other writer of the field, such as a msgpack instantiation,
does not use a direct byte store at displacement `0xb9a`. It must build the value elsewhere and copy it.
This negative result covers direct stores only.

**Chain names (inference).** This packet observes three facts: tag 0 panics with `invalid chain`, tags
1–3 select distinct statics, and tag 3 alone has B's set and the gated set. Two earlier packets fix the
same order for this type's names. `RE-015-chain-codec-115` gives the `Chain` serializer and visitors
tags 0..3 = `Local`, `Sandbox`, `Testnet`, `Mainnet`. `RE-012-cli-config-115` stores the required CLI
`--chain` value with the same mapping at config `+0x90`. On that basis: 0 = Local (panic), 1 = Sandbox,
2 = Testnet, 3 = Mainnet. This packet does not show one function that ties the `enum Chain` visitor to
the name-table visitors.

## Implementation and comparison

`src/l1-shared/src/chain_ext.rs` already held the three tag sets, with values identical to this
packet. It now also models selector B: `chain_wrapper_addresses` and `is_chain_wrapper_address`
return `MAINNET_WRAPPER_ADDRESSES` (the Mainnet set plus `MAINNET_WRAPPER_EXTRA`, 5 sorted keys) for
Mainnet and fall back to `chain_addresses` otherwise. `Local` therefore keeps the `invalid chain`
error. It also adds the gated static as the constant `GATED_TAG3_ADDRESSES`. No selector function is
offered for that set because the type of its `+0x72` gate byte is not established. The code is
independently written, MIT, std only.

`src/l1-shared/tests/chain_selectors.rs` includes this packet's `records.json` at compile time. It
requires all five Rust sets to equal the binary-derived `"contents"` rows. It checks that B differs
from A only for Mainnet and that the extra key is a B member but not an A member. A one-byte change
to either the Rust set or the records text must be detected. `rust-tests.log` holds the observed run
under rustc 1.95.0 with `--offline --locked`: 4 new and 9 existing tests pass. It also holds the
dependent `action-dispatch` `cargo check --tests` and the base control, where the new test file
fails to resolve the new items. Existing consumers (`src/node115-staking` `protected_validators` and
`exempt_validators`) still take caller-supplied sets and are not rewired here. No compiled comparison
or byte window is registered.

Corruption controls (`records.json` → `controls`): each mutates an in-memory copy and must be rejected
by the named check.

| Mutation | Rejected by |
| --- | --- |
| swap the jump-table words for tags 1 and 2 | jump-table arm map |
| selector B compares with 2 | selector B facts |
| one byte of a tag-2 key immediate (`0x46e8813`) | set contents |
| RELATIVE addend of `0x64fdb70` → tag-1 initializer | static/initializer map |
| initial state of `0x64fdb68` set to 0 | static file bytes |
| `mov eax, [0x64fdb68]` turned into a store (`8b`→`89`) | no-store check |
| panic text byte, Location line | panic arm |
| `enum Chain` text | type binding |
| wrapper extra-key immediate | initializer facts |
| wrong input digest | digest gate before parsing |

## Results and limitations

- 2 selector entries, 5 statics, 5 initializers (4,516 bytes) and 128 instruction facts are verified.
  The 28 selector calls (25 via slot A, including B's tail jump, and 3 via slot B) are complete for
  direct references in FDE-covered `.text`. 11/11 controls are rejected.
- **Runtime override:** the 55 references to the statics include no store. The statics' addresses
  reach only the `Once::call` capture and returned references. Their contents are therefore fixed by
  the five initializers, and the only selection input is the tag byte. That byte is runtime data: the
  deserialized `Chain` field at `+0xb9a` (or `+0x170a`), `+0x556`, `+0x72` or register arguments. The
  CLI `--chain` value is required (RE-012). The path from config `+0x90` into these fields is not traced.
- The census does not cover references from code without FDEs, computed or indirect pointers, or
  linear-decode desynchronization. No candidate was left unexplained.
- The set semantics of `0x451de70`, `0x37090e0`, `0x370bed0` and `0x391c6a0` and the `LazyLock`/`Once`
  roles are inferences from call shape and the std `once.rs` Location. Tags above 3 are not claimed.
- Two tag-2 keys also occur in a separate `.rodata` table at `0x7c9381`/`0x7c9395`. That table is not
  referenced by this selector family and is not interpreted here.
- No progress gate is requested. This is one selector family, not the `constants` component.

Next question: in the msgpack instantiation of the state sequence/map visitor that owns `+0xb9a`, which
code writes the `Chain` byte, and does any startup path compare or overwrite it with the CLI `--chain`
value at config `+0x90` (wrong-network rejection versus override)?
