# RE-011 #3922: hash-count reader close-error priority and ownership

Component evm-rpc; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `0453e953e022d4350e14737bfded8faec5e7866f`. Static evidence and an
independent MIT Rust helper-outcome model. No gate or identity claim.

## Gap and overlap

The preceding count-map and hash-value packets bind the block-count hash
request to reader 0x298e150 and its 32-byte collector. They leave enclosing
close-error precedence open. This packet closes that specific normal-return
ownership decision, including all three close-error payload cleanup branches.
The generic close helper is already documented in RE-004-node115-nonce-key-decode/
positional-parent; the position adapter is reconstructed in
RE-014-node115-json-error-position and linked by RE-002-node115-json-position-errors-link.
Those are dependency evidence, not new implementation credit here. Catalogue
scope is JSON-RPC routing/reads/forwarding; seed-candidates has no inferred seeds.
Final fetched main and overlap search are recorded in validation.txt.

## Observed control flow

All addresses are original ELF virtual addresses. observations.json contains
actual CIE/FDE/LSDA records, complete FDE hashes and six compact raw instruction
windows. FDE intervals are reader 0x298e150..0x298e7fe, close helper
0x1d77cf0..0x1d77df0 and position adapter 0x2cf8390..0x2cf83e5.
Complete linear decoding is checked, not complete reachable CFG/unwind closure.

After the array collector returns, 0x298e28a..0x298e2a4 restores the guarded
depth counter before loading the collector tag into ebp and error/payload word
into r15. At 0x298e2b1 the close helper is called before testing that tag.
Its cursor changes can therefore occur even when the collector already failed.
The checked normal-return selection is:

| Collector | Close | Result source | Close cleanup |
| --- | --- | --- | --- |
| success | null | 32-byte payload | none |
| success | error pointer | close error | ownership transferred |
| error | null | collector error | none |
| error | error pointer | collector error | discarded close error released |

At 0x298e2b6 the low bit of the collector tag selects 0x298e621 on error.
Only the success arm tests the close pointer and replaces r15 at 0x298e6b4.
The collision arm retains r15 and examines the discarded close object's tag:

- tag 1 calls 0x29eca70 with object+8 at 0x298e6d9;
- tag 0 reads the word at object+16; nonzero passes object+8 and that word
  to the release slot at 0x298e658, while zero skips that release;
- other tags bypass payload cleanup.

All nonnull discarded close objects reach 0x298e6de: release the outer object
with size 40 and edx=0 through slot 0x64df4a0. The replay checks that slot's
RELATIVE relocation and the same slot in the position adapter. Payload labels
Message/Custom/Code in probe.rs are inferred descriptive names; raw tag/layout
observations above do not depend on these names. The allocator body and custom
payload destructor internals are not claimed recovered.

At 0x298e6ee the selected pointer and current reader enter 0x2cf8390; output is
stored at result+8 with tag 1. The adapter preserves errors whose +24 word is
nonzero; otherwise it calls 0x1d77b20 before releasing the original 40-byte
wrapper. Thus error-source priority precedes position adjustment using the
reader state after closing. This is not a claim of concrete malformed-JSON
acceptance or exact final line/column without the upstream cursor trace.

## Replay and comparison

From repository root:

```sh
python3 -B research/work-items/RE-011-i3922-evm-rpc-ownership-hash-close-priority/replay.py
```

The no-argument replay authenticates the full ELF, verifies saved observations,
checks 27 original instruction anchors and three slot edges, and rejects an
INT3 mutation at each anchor. Two semantic controls distinguish reversed
priority and omitted cleanup in the simultaneous-error case. Its ten rows
cross collector success/error with close success, zero/nonzero message length,
custom payload, and other code. Independent Rust enum/match logic is compiled
sequentially with rustc edition 2021 at opt-level 0 and 2; both outputs must
match the checked branch projection. Only that authored model runs. Temporary
executables live under ignored work/ and are removed; tracked files are never
written by the default replay. Python requires Capstone and pyelftools.

No Cargo dependencies, target execution, transplanted bytes, normalized masks,
compiled byte equality or full JSON parser differential test is involved.
Assumptions: valid collector tags 0/1, valid distinct owned errors, normal
helper/allocator returns, and reader state satisfying prior bounds. Boundary
controls cover zero/nonzero allocation length and null/non-null close pointers.
Depth overflow/panic and unwind paths remain outside this ownership projection.

## Validation and remaining work

make doctor verify and make reproduce passed; exact focused results and tool
versions are in validation.txt. The first exploratory objdump used the wrong
path artifacts/hl-node and failed; all evidence uses artifacts/node/115/hl-node.
Full suite/catalogue remain coordinator-owned. No shared source or old packet
is modified. This resolves ten normal-return helper combinations, not the full
reader or RPC component. Next distinct gap: establish the byte-reader numeric
admission and cursor behavior at 0x1df1480 so extra-probe failures can be composed
with this now-established final error priority on concrete inputs.
