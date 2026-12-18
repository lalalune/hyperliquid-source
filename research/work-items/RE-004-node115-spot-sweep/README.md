# RE-004 #3908 — Collect and cancel pending spot requests

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT probe based on bdff2bb196 and the [combined removal model](../RE-004-node115-spot-removal-signal/)
at e173f38370. Addresses are ELF VAs, ends exclusive.

## Question and observations

Does the bracketed FDE at 0x2d2e980..0x2d2ec8e construct the input to
the spot signal from both nested stores? The existing DEX registry
[dispatch](../RE-007-node115-dex-registry-sweep-dispatch/) followed
the call but left this callee opaque. The sole direct text call found
is e8e15c1300 at 0x2bf8c9a in 0x2bf8ae0. Immediately before it the
caller supplies R15+0x3ce8, R15 and the address of an empty vector
on the stack. No indirect caller census is claimed.

The callee checks +0x38 before +0x18 against the map niche
0x8000000000000000. The ring paths scale by 56. At 0x2d2eae0
the first iterator begins at RSP+0x78 and the second at RSP+0x180.
The 264-byte spacing agrees with the earlier [chain hints](../RE-001-node115-chain-hints/).
Here the captured account is 20 bytes and the inner map is at outer
row +24. At 0x229bdcd the first outer cursor advances by 56. At
0x229be90 and 0x229be99 it reads the account as 4 bytes at +16 and
16 bytes at +0. The first inner ring advances by 96 at 0x229bd5a.

The call at 0x2d2ebaf collects before the first mutation. The loop at
0x2d2ebf0 takes the key at row +24, copies the account at +0..20
and supplies the same state, context and event sink to 0x2d32af0.
The reason word at RSP+0x60 is 0x8000000000000001 after the increment
at 0x2d2ebd4. Each iteration advances by 32. Normal completion frees
the temporary allocation for nonzero capacity and clears a qword at
state +16 at 0x2d2ec4d, even for empty input. The LSDA at 0x27ae8c
covers offsets [0x293,0x2ab) with landing pad +0x2e7. That path
releases the temporary and resumes unwinding without clearing +16.

## Inference and implementation

The prior spot [removal](../RE-004-node115-spot-trigger-removal/)
and [signal](../RE-004-node115-spot-signal-views/) give the store and
row roles. sweep.rs models trigger keys followed by running keys, then
one signal per collected pair. The signal removes a trigger first
on duplicate keys. Cancel names the observed empty reason variant.
The business meaning of +16 and the wider state remain unknown.
Allocation to assets follows the spot-specific signal and the two
typed stores. The enclosing dispatch and generic helpers are excluded.

This probe assembles existing MIT fragments in a scratch copy of the
locked view harness. Making signal private changes its reference from
a hoisted GOT load to a local call. With that change alone the sweep
was 798 bytes. Inlining the map iterator constructor gave 782 bytes.
Removing the inline hints on next and size_hint in that copy retained
the sweep and recovered the full size hint. The source tree's base map
is unchanged.

## Comparison and controls

One complete FDE compared with one rustc STT_FUNC. Zero raw-identical
bodies, one relocation-qualified, zero unmatched in this single-body
denominator. 764/782 raw positions agree. The five actual RELA fields
are four bytes each with addend -4. Placing them gives exact equality.
No instruction, branch or other operand is masked.

| Call site | Field offset | Relocation | Binding |
| --- | ---: | --- | --- |
| 0x2d2ebaf | 560 | PLT32 | 0x2369600 collector |
| 0x2d2ec26 | 679 | PLT32 | 0x2d32af0 local signal |
| 0x2d2ec47 | 713 | GOTPCREL | 0x64df4a0 release slot |
| 0x2d2ec80 | 770 | GOTPCREL | 0x64df4a0 release slot |
| 0x2d2ec89 | 778 | PLT32 | 0x63f0a50 unwind PLT |

The slot resolves to 0x635de30. The PLT jumps through 0x64ee178.
The 84-byte FDE and CIE agree outside initial PC, CIE backlink,
LSDA placement and personality. The 20 LSDA bytes agree verbatim.
All 782 source flips, five one-byte binding shifts and truncation fail.
The only other masked text hit is 0x2d2ec90..0x2d2ef9e. It calls
0x2346690 and 0x2d32de0 instead. Only 0x2d2e980 is registered.
census.json retains raw differences, fields, frames, xrefs and controls.
bodies.bin is the unplaced compiler body.

## Reproduce

Run from the checkout root on Linux x86-64 with Python, pyelftools,
Capstone and the vendored inputs. offline.log includes tool versions,
digests and results. The two clean builds use rustc 1.95.0, ThinLTO,
256 codegen units, overflow checks, save-temps and four build jobs.
Only synthetic Rust tests run. No captured executable is launched.

```sh
p=research/work-items/RE-004-node115-spot-sweep
bash "$p/check.sh" >work/spot-sweep.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2bf8c70 --stop-address=0x2bf8ca4 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2d2e980 --stop-address=0x2d2ec8e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x229bce0 --stop-address=0x229c66a artifacts/node/115/hl-node
make verify catalogue-check
```

To regenerate use check.sh --generate and the existing shard procedure.

```sh
python3 -B -c 'import runpy,sys; sys.path.insert(0,sys.argv[1]); import census; runpy.run_path(str(census.views.SIBLING/"register.py"))' "$p"
make catalogue
```

## Results and limitations

All nine tests pass. The new tests cover 16 inner and outer map shape
combinations with wrapped rings, small trees, zero and maximum keys,
a repeated pair, 128 ordered events, a preexisting event and empty
repeat sweeps. Missing metadata forces a Rust panic after the first
removal. The running copy and +16 survive. These are checks on the
model. Actual panic behavior and reachable insertion histories remain
open.

The collector at 0x2369600..0x23697f9 gives 446/505 raw equal, 15
differences outside 11 fields, all in the first row copy and pointer
store. The node takes the source address into RAX and stores through
RBP. The object reads directly from the stack and stores through RAX.
CFI and LSDA agree. Its two step calls reach 0x229bce0 (2395 compiler
bytes versus 2442). Both hint calls reach 0x229e160 (1628 raw equal,
already credited). No helper is registered here.

The local signal remains 748 versus 750. Its two removal and two
view functions retain all 6219 compiler bytes and pass the previous
placement checks. The signal's cleanup graph remains incomplete.
For the unrelated variant at 0x2dfdc40 the 238-byte body still qualifies
and LSDA agrees. A strict frame check failed in this build. The source
FDE is 76 versus 72 bytes with four extra trailing zeros and a changed
length word. Both records are retained. There is no vtable operand
in the sweep. Downstream bindings, allocator implementation, global
data, component denominator and whole ELF identity remain open.
No gate requested. Next isolate why the two inner tree paths in
0x229bce0 compile differently with the same row strides.
