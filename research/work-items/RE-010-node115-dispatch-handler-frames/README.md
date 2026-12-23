# RE-010 · Rebuilding 26 handler and dependency frames

Static Linux x86-64 node #115 comparison for #3924 and #11364.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Investigation base `4777e4091375cc1917d6a0fa6e9704853f30d3d7`.
Rechecked on `f43d954ab3a8ef2b46ae7274ebef8d4aa866a83e`.
The scope is the 21 previously unmeasured entries in the
[dispatch ledger](../RE-010-node115-action-dispatch-unwind-ledger/) and five
later registrations. All addresses are linked ELF virtual addresses.

## Results

The [object replay](offline.log) gives 22 equal unwind records over 12,504
text bytes and four cases over 2,048 bytes with four extra trailing
DW_CFA_nop bytes in each compiled frame. The latter are cancel 0x2608f40,
one-element error vector 0x420cba0, TokenDelegate 0x55f3d50 and SystemSpotSend
0x5869130. No other difference remains in the compared unwind fields.
The [records](frames.json) retain the complete compiler bodies, symbols,
raw comparison offsets, actual relocation fields, CIE, call frame program,
personality, LSDA, types and decoded call-site entries. The comparison
resolves link-time pointers following [unwind_compare_115.py](../../../tools/unwind_compare_115.py).
Text matches at 13,606/14,552 raw bytes and all 13,500 bytes outside
263 four-byte fields. The code and frame comparisons are separate.

* Four referrer wrappers at 0x23853b0, 0x285c730, 0x532ec80 and 0x5342cd0
  are compiled alone and as two modules in one crate. The input is the
  [registration](../RE-010-node115-referral-code-source/inner-wrappers/)
  and [assignment](../RE-010-node115-set-referrer-source/inner-wrappers/)
  Rust code. Moving the crate attribute and naming the two exports keeps
  the same text and relocation sites. Each single-function build has four
  extra trailing nops. Both paired frames match. The two writer slots
  resolve to 0x3c193d0 and 0x3c17590 respectively.
* The [DEX-name selectors](../RE-010-i3924-action-dispatch-dex-name-keys-wave2/)
  at 0x5349d90 and 0x5349ec0 originally have only three call-site entries.
  They omit [0,122) with no landing, which contains the call through
  0x64e6a68 → 0x446af70. Both protect [122,135) → +264 and [267,277) → +285.
  The old lookup always returns an error. Building the same selector
  functions against the separate [lookup](lookup.rs) restores the leading
  entry, keeping the exact 291 object bytes and all five relocation positions
  in each case. The old tables remain in the records.
* For 0x2bdb920 and its five asset selectors, the original retained link
  provides symbols, operand definitions, table references and exception
  data together. The [group](../RE-010-node115-dispatch-low-group-router/)
  and [asset](../RE-010-node115-dispatch-low-asset-scopes/) checks also
  replay all 92 table destinations and check both sides of the relocations.
  The [timed send](../RE-010-node115-dispatch-high-system-spot-send/) is taken
  from its own link before the recording build can replace it.
* For the other 13 functions the replay selects whole object symbols by
  name, extent and matching bytes outside ELF relocation fields. These are
  the size formatter, reduction classifier, resolver copy, TokenDelegate
  copy, direct linked-user handler, error vector, two record serializers,
  four L1 map key collectors and journal writer. This selection uses the
  target FDE directly, including when a generated catalogue lacks a row.

## Limits and controls

The [registry scan](../RE-007-node115-dex-registry-logic-byte-matches/main.rs)
and [dispatch selection](../../../src/action-dispatch/src/selection.rs)
support the lookup model. It reads an id at +0x50, skips the minimum signed
kind at +0x378, and compares the name reached through +0x4a0 at a stride of
0x510. Empty names select the first row. Failure on an empty table is
modeled by indexed access. [Source tests](cases.rs) cover both context
offsets, empty input, an absent name, duplicate and skipped rows, and 100
versus 101 UTF-8 bytes. These tests exercise the independent build only.
The lookup body, exact panic path, original crate boundary and flag choices
remain unproved. The matching frames do not establish full handler behavior.

The standalone TokenDelegate verifier hit a stored-output assertion and
the full line serializer build rejected a prior tools/byte_progress.py hash.
For this comparison [rebuild.py](rebuild.py) uses the delegate's original
Rust flags directly and the serializer's retained Rust link only. Neither
older packet is changed. The group probe also retains mismatched callee
lengths for liquidation and net in the log. No callee, data, vtable,
relocation-target closure or new byte coverage is claimed for these results.

## Offline replay

Run at the repository root with Linux x86-64, rustc 1.95.0, LLVM 22.1.2,
Cargo's locked offline dependencies, GNU patch, Python with Capstone and
pyelftools 0.33. Only independent Rust programs are built and tested.
The first command checks the stored observations without compilation.

```sh
p=research/work-items/RE-010-node115-dispatch-handler-frames
python3 -B "$p/replay.py"
python3 -B "$p/rebuild.py"
python3 -B "$p/replay.py" --objects
python3 -B -m unittest discover -s tests -p 'test_action_dispatch_handler_frames_115.py'
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The six PACKETS entries reuse the existing collect.py object cache under
work/action-dispatch-unwind. Start in a clean checkout for a cold build.
The full replay requires equality with the committed observations, including
the linked displacements. Compiler or path drift should be inspected.
