# RE-001 #3914: canonical token-owner lookup by name

Component: l1-shared. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `2d65fbbc2`; latest-main overlap checked through `e4a078f0b`.
Independent MIT Rust implementation; static evidence only, no captured execution.

## New implementation and scope

`src/node115-token-id/src/owner_lookup.rs` recovers the complete logical lookup
needed by the canonical-owner gate before token-ID encoding: either a sorted
ring or a BTreeMap maps a **name alone** to 20 owner bytes. The Rust API preserves
borrowed-result/absence behavior and exposes the ring's logical search/insertion
index. This supplies an independently buildable module under the component crate where
previously the token policy left a callback. Its public crate-root export is
blocked by the immutable source pin described below; tests import the new module
by path. It is not yet exposed by the production crate root. It does not implement insertion, representation
conversion, token registration, or native-memory decoding.

The prior worker commit `32d7df24e` remains on its preserved branch. Its
name-gate files are untouched. That packet's remaining question called this a
TokenSpec-keyed lookup; fresh inspection narrows that inference: the callee
reads only the first String field and never the decimals. The new module can
supply the policy's owner callback, but that pending policy is not integrated
or modified here.

This is **not new catalogue byte coverage**. The generic stand-in comparison
`node115-alt-l1map-ops-3cc6780` already covers the lookup body, and
`node115-upper-twin-4558a10` covers the ring search as a rust-alloc twin.
The new result is a concrete token-name/owner specialization, its caller binding,
and fresh build and boundary controls. Neither a full identity nor a gate change
is requested. The empty seed-candidates catalogue supplied no additional leads.

## Original observations and inference

`observations.asm` preserves original instruction bytes with ELF virtual
addresses. `records.json` includes target hashes, full compiler body bytes,
relocations, call operands and branch edges. Actual .eh_frame records plus complete
instruction decoding establish the selected extents:

- `0x3cc6780..0x3cc68d7` (343 bytes): the first container word's `neg/jno`
  distinguishes the tree sentinel `0x8000000000000000` from the ring.
  The ring calls `0x4558a10`, tests the Result tag and logical length, adds the
  ring head with one capacity subtraction, and returns `base + index*48 + 24`.
- The tree reads name pointer/length from key offsets +8/+16, uses 24-byte keys,
  20-byte values at node +0x110, count at +0x1ee, children at +0x1f0 and height
  from container +0x10. It compares the query and stored names bytewise, with
  length as the prefix tie-breaker; an equal key returns the owner, otherwise
  traversal chooses the insertion edge or returns null at leaf height zero.
- `0x4558a10..0x4558cd2` (706 bytes): ring search chooses a physical slice based
  on the first key of the wrapped suffix, then binary searches that slice and
  returns a logical index in rdx, with success/error tag in rax.
- Caller slice `0x3c48e2f..0x3c48eb1`, inside actual FDE
  `0x3c48b40..0x3c49212`: rdi is state+0x2a8; rsi is the local TokenSpec's
  first field; call at `0x3c48e3b`. A nonnull result supplies 16+4 bytes. The
  supplied-owner tag must equal 1; the byte comparison combines 16- and 4-byte
  lanes and requires mask 0xffff. Null, wrong tag or unequal bytes reject.

Names/types are inferred from this caller and the prior registration evidence;
the observations themselves are loads, offsets, comparison direction and calls.
All five ring-search indirect calls resolve to **the ELF imported symbol memcmp**
at slot `0x64dfb50`; the lookup shares that slot and calls the ring helper directly.
No imported libc implementation or native layout beyond these accesses is claimed.

## Compiler comparison and honest mismatches

The ordinary library build produces the complete 706-byte search with 686/686
non-relocation bytes equal. Five real GOTPCREL relocation fields (offsets 119,
344, 433, 569, 645; width 4; addend -4) account for all 20 differences. Their
source symbol and target slot are checked. No opcodes, immediates, register
operands, branches or padding are masked. Two independent object builds agree.

The lookup wrapper is **344 versus 343 bytes**, because this library emits an
indirect call to the public search helper. Its complete bytes and relocations
are retained, without aligning, trimming or patching them. `probe.rs` is a
replayable private binary-context experiment: 336/627-byte wrapper/search bodies,
so both are extent mismatches. `experiments.json` retains compact raw compiler
results for two earlier rejected source variants: direct inline binary search
(1,054-byte wrapper) and crate-private search (354/627 bytes). Those historical
variants are described but not current implementation or accepted matches.
A ThinLTO exported-retainer experiment likewise gave 336/627, no improvement.
Exact original compiler flags, native layout/ABI identity, exception metadata,
libc behavior, allocation/unwind behavior and whole-node identity remain open.

## Replay and verification

From repository root, no arguments, with no tracked-file writes:

```sh
python3 research/work-items/RE-001-i3914-l1-shared-rebuild-owner-name/replay.py
```

Replay authenticates the target, verifies FDEs/CFG/caller operands/imports,
builds the actual component module twice, checks the stored comparisons and
runs the full token-ID crate tests in debug and release. Output is confined to
ignored `work/worker40-owner-name-replay`. `--record` was used only to author the
new records. Rust 1.95.0 (59807616e, LLVM 22.1.2), edition 2021, opt-level 3 for
object comparisons, default other rustc flags; Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33. Cargo is offline/locked with at most two jobs and existing path
dependencies; no manifest or dependency change.

Three new tests exhaust small rings at capacities 1..24, every head and every
length with positive, absent and insertion-index controls; they assert that
more than 1,000 genuinely wrapped shapes were tested. Tree tests span empty,
leaf and internal-node sizes through 256 entries, exact/prefix/NUL/case/Unicode
names and all 20 single-byte owner corruptions. Decimal variation confirms the
new API consumes names only. These are authored-code tests, not observed native
execution. Six static comparator controls reject opcode mutation, a missing
relocation, an extended body, wrong import name, shifted callee and wrong digest.

Baseline `make doctor verify` and `make reproduce` succeeded (logs under
`work/worker40-round7/`). `validation.txt` retains focused results. One initial
replay failed because the caller slice included the neighboring cleanup call;
the slice was bounded at the gate's end and the exact call list then passed.
Final `make verify` initially failed with `Packet file digest mismatch:
src/node115-token-id/src/lib.rs`: the older derivation packet pins that file.
The attempted one-line module export was restored exactly; the new tests use a
path import of the new module. The prior evidence remains untouched. The restored tree passes final `make verify`. Public
export needs coordinator resolution of that source pin. No verification failure
was waived. Full repository suite/catalogue validation
and publication remain coordinator-owned.

Remaining next step: resolve the existing source pin to export the module, then wire this name-only lookup into the pending token policy
with the appropriate representation initialization and recover its mutation
path. The complete registration and component acceptance criteria remain open.
