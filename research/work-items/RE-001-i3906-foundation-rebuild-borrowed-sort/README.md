# RE-001 #3906: borrowed-key insertion-sort operand closure

Foundation collection support, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. No gate changes or newly discovered coverage claim.
Source revision, precise prior catalogue records and compiler version are in
provenance.json. Only this new packet is changed.

## Result and ownership

A new, minimal safe Rust instantiation of stable sorting borrowed pairs emits
the complete 223-byte insertion helper at both `0x26c7790..0x26c786f` and
`0x53ec940..0x53eca1f`. Both prior catalogue entries retained one unresolved
four-byte relocation. Each fresh compiler body agrees at 219/223 raw bytes;
placing its actual GOTPCREL field yields **223/223 bytes**, or **446/446** over
the two copies. No masks remain after placement. No source instructions are
patched, clipped or transplanted. This closes an operand comparison gap;
these are existing measured windows, not 446 new reconstructed bytes.

The compiler symbol identifies Rust core insertion_sort_shift_left. The new
probe sorts `(&Key, &u64)` pairs, with a derived-order 20-byte Key. This is a
layout witness, not recovery of nominal user types. The helper is licensed
Rust core code (MIT OR Apache-2.0), not private foundation logic. New probe,
checker and prose are MIT. The existing from-iterator packet supplies the
focused original source-body hash and relocation record in focused-inputs.json;
no prior packet, changing crate, historical git object or whole catalogue is a
replay dependency. The seed catalogue has no seed records and points to work
items; actual FDEs and callers provide the boundaries here.

## Observations

Both ELF VA intervals are complete target FDE extents and complete emitted
function sections. Every byte decodes; every direct local branch reaches an
instruction boundary. The bodies operate on 16-byte pairs and compare exactly
20 bytes through two register calls at +145 and +206. The GOT load at +71 has
its four-byte relocation at +74: R_X86_64_GOTPCREL, addend -4, compiler symbol
`memcmp`. Target `.rela.dyn` independently identifies slot `0x64dfb50` as
R_X86_64_GLOB_DAT for `memcmp`, addend zero. Thus the binding is not an arbitrary
address decoded and accepted solely because it reproduces the target bytes.
The dynamic implementation of memcmp remains outside the comparison.

A static direct-call scan validates four calls on decoded instruction boundaries:
`0x23b3e69` and `0x2cfc710` reach the first helper; `0x4d54ba0` and `0x5170039`
reach the second. The map constructors at `0x2cfc550` and `0x4d549e0` were already
reconstructed in the from-iterator packet. This supports collection/foundation
allocation; it does not establish exhaustive indirect callers. observations.json
retains the small original bodies, file offsets, FDE bytes, local CFG edges,
compiler bytes, relocation and import records, and exact comparison counts.

## Reproduce

From repository root:

```sh
python3 research/work-items/RE-001-i3906-foundation-rebuild-borrowed-sort/replay.py
```

No arguments. Requires the authenticated artifact, rustc 1.95.0 (LLVM 22.1.2),
Python 3, pyelftools and Capstone. Uses no Cargo dependencies or network. Exact
compiler flags are in replay.py: edition 2024, opt-level 3, overflow checks,
16 codegen units, object output. Two sequential fresh builds are compared.
Only the authored Rust test binary executes; neither target nor compiler probe
object executes. Temporary outputs stay under ignored work/.

Every one of 446 target bytes is mutated and rejected. Operand-byte mutations
still pass the old mask and fail the new full comparison. Two wrong GOT-slot
bindings, four shortened/extended bodies and two interior-entry controls are
rejected. Two Rust tests cover lengths 0 through 96, stable duplicate ordering,
empty and singleton inputs, signed-byte traps (0/127/128/255), comparison at each
of the 20 key bytes, and preservation of borrowed key/value associations.
These test reconstructed source against a rank oracle, not captured execution.
The private helper's invalid sorted-prefix precondition is not invoked; the
public stable sort establishes it. This is not a claim of target panic behavior.

## Validation and limitations

make doctor verify and make reproduce passed. The final no-argument replay is
also run from two separate absolute isolated roots containing only this packet
and the target artifact; no source tree, shared crate, historical objects or
prior evidence is needed. Exact results are retained in validation.log.
An initial probe with raw array references emitted 205 bytes, not 223; wrapping
the key in a derived-order type and using 16 CGUs reproduces the recorded body.
An initial no_mangle declaration was rejected by forbid(unsafe_code) and removed.
Neither failed attempt is credited. These choices reproduce this context, not
an assertion about the original build partition.

FDE bytes establish bounds but CIE/unwind semantic equivalence is unproved.
Original nominal types, helper prefix-invariant callers beyond observed direct
edges, dynamic memcmp implementation, full linked binary and foundation identity
remain open. Full-suite/catalogue checks are coordinator-owned. Next: resolve
the complete constructor call graph and exception metadata around the two
observed map callers; the present result closes only their sorting dependency.
