# RE-001 #11389 #3929: close the bridge reader Expected-vtable references

Component allocation: bridge. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is static comparison evidence, not new Rust implementation or coverage.

## Bounded question and upstream overlap

At base `b2ebe0cd1`, the twelve 653-byte readers selected by the prior worker
packet are already registered by `RE-002-node115-harness-rematch-01`. That packet
also already identifies the target's `RawSignatureTracker` error text. Neither
fact is claimed as new here. `overlap.json` records all twelve registered IDs
and the previously registered formatter.

The unresolved gap is the three `? / writable` references per reader in the
upstream census. This packet closes those **36 reference occurrences to three
unique Expected vtables**, through their data layout, actual ELF RELATIVE
relocations, and the complete 23-byte method body. Replay verifies that each
reference is unresolved in the pinned upstream census before reporting it.
It leaves the upstream census and every existing packet untouched.

The earlier worker commit is `fee38dbad3f557089d7bb0dae370e3f342d66ebf`.
Source, lockfile and parser pins are in `inputs.json`; all were checked unchanged
between that commit and this base (the newly pinned upstream census is separate).
The bridge harness is independently authored MIT Rust. Its compiled reader and
public serde_core formatter snapshots are comparison inputs, never installed or
executed as node code. No new source build is claimed in this increment.

## Observations

All coordinates below are ELF virtual addresses. Replay checks actual CIE/FDE
extents with `tools/fde_extents.py`, not just the unwind start index.

| Reader group | String descriptor | Expected vtable | Method relocation |
| --- | --- | --- | --- |
| `0x18782c0`, `0x1878550`, `0x1878cc0`, `0x1878f50` | `0x641f8d0` | `0x641ce90` | `0x641cea8 -> 0x5c4f180` |
| `0x2fff3a0`, `0x2fff8a0`, `0x3000760`, `0x30009f0` | `0x6464e80` | `0x64624d0` | `0x64624e8 -> 0x5c4f180` |
| `0x484ca30`, `0x484ccc0`, `0x484d1c0`, `0x484d930` | `0x649a2c8` | `0x64978f8` | `0x6497910 -> 0x5c4f180` |

Each 32-byte vtable has `(drop, size, alignment) = (0, 16, 8)` followed by a
RELATIVE relocation to the method. The compiled source vtable has exactly the
same header and an R_X86_64_64 relocation at offset 24 naming
`serde_core::de::Expected::fmt` for `&str`. `inputs.json` preserves that source
relocation, symbol, section bytes and the defining source/object hashes.

The target method FDE is `[0x5c4f180, 0x5c4f197)`. All 23 bytes match the compiled
source helper **raw**, without masks or relocations. Its instructions load the
string pointer/length from the first argument and forward them through the
formatter's method slot at offset 24. The licensed serde_core source at
`src/node-runtime/vendor/serde_core-1.0.229/src/de/mod.rs` has the corresponding
`impl Expected for &str` calling `formatter.write_str(self)`.

For each reader the descriptor/vtable operand pairs are at body offsets
`(41,48)`, `(353,360)`, `(492,499)`. Replay checks the surrounding LEA opcodes,
the following direct call opcode, signed displacements and pointer relocations.
The three calls in each reader go to an invalid-length helper; its address is
recorded but this packet does not claim new recursive closure of that helper.
`reader.asm` retains one complete representative; `expected-fmt.asm` retains
the complete method disassembly. Trailing objdump whitespace is stripped;
instruction bytes and addresses are unchanged. `results.json` retains raw descriptor/vtable
bytes, strings, method bytes, addresses and body hashes for all 36 paths.

The unchanged source snapshot says `struct VoteTrackerInner with 3 elements`
(39 bytes), whereas all twelve targets use `struct RawSignatureTracker with 3
elements` (42 bytes). This known mismatch is retained as a negative identity
control. The reader code matches on 569 non-relocation bytes of 653; precisely
21 four-byte operands are masked according to the original compiler relocation
records in `inputs.json`. Resolving the vtable does **not** make the readers
raw-equal or fix the differing diagnostic string.

## Replay and checks

From repository root, with Python 3 and pyelftools installed:

```sh
python3 -B research/work-items/RE-001-i11389-r6w30-bridge-expected-identity/replay.py
```

The script locates the repository relative to its own file, so it also runs from
any working directory. It uses no prior worker packet, object-cache directory,
network, target execution or absolute checkout path. Full target and input
hashes are checked before interpretation. Saved results must reproduce exactly.
The source snapshots were extracted from the prior worker's retained post-ThinLTO
release ELF objects, with object basenames/full hashes recorded. The prior build
used rustc 1.95.0, the committed release profile (opt-level 3, thin LTO, overflow
checks), and `-C save-temps -C symbol-mangling-version=v0`, offline/locked. This
replay validates those captured comparison inputs; it does not rebuild them.

Ten controls reject: a truncated reader, an unmasked instruction-bit change,
a shifted descriptor operand, a shifted vtable operand, a missing string
relocation, a wrong string pointer, an interior method pointer, a missing method
relocation, a wrong method byte, and a wrong string length. The known source
string mismatch remains rejected separately for all twelve readers.

- `make doctor verify`: passed; `doctor-verify.log`; final staged-packet verification in `final-verify.log`.
- `python3 -B -m unittest -v tests/test_alt_state_decoders_115.py`: 62 passed;
  `focused-tests.log`.
- `make reproduce`: passed; `reproduce.log`.
- Root replay and replay from the packet directory: passed; saved replay logs.
- `git diff --check`: passed before commit.

`versions.txt` records the observed tools. An initial snapshot extraction tried
reading the old compressed census through Git and encountered its LFS pointer
rather than gzip data; no result was accepted. Extraction instead used the
retained compiler ELF objects and the prior committed candidate list. No
existing evidence was changed. The broader suite/catalogue remains coordinator
work; no claim that those checks ran here.

## Inferences and remaining gaps

The vtable is identified by source layout, relocation identity and a raw-exact
compiled method, not merely by its location in writable/relocated data. The
formatter still makes an indirect call through its caller-supplied formatter;
this packet does not establish all possible formatter implementations.

Generic reader parameters, record ownership beyond this bridge allocation,
helper recursion, panic Locations, exception metadata and whole-node behavior
remain outside this closure. No registered window, generated catalogue, milestone
or acceptance gate changes. Next: resolve the still-open panic Location data
references against their compiled source records, retaining source-path drift.
