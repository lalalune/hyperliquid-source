# RE-005 · #3912 · Direct calls from the eleven Action dispatchers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can the children and callers of the eleven dispatchers predict the next
call destination for each arm without reading any dispatcher instructions?

## Evidence

- Change types: non-ui
- Test results: [Offline output](validation.txt) on Linux x86-64, reference `562a16feb01e8d0dafecb812e42954c9308a708b` plus the changes described here. Both inventories reproduced. The 43 focused Python tests, 98 action-wire Rust tests, eight alternate serializer tests and action-wire Clippy passed.
- Proof of change: [Comparison and witnesses](comparison.json) for all 112,264 bytes. The [call log](operands.tsv) covers every PLT32 field. 679 singleton predictions agree, including one already linked by Wave 1. The [placed archive](placed.hex) raises raw equality from 108,872 to 111,139 bytes. All 11 FDEs agree outside the remaining 321 four-byte fields. Zero complete FDEs are raw-equal. No additional function or coverage credit.
- Runtime logs: [Original failures, static comparisons, tests and builds](validation.txt). Only independent programs ran. The captured executables were read as data. The absolute checkout prefix is removed from the log.

## Derivation

[dispatch_calls.py](dispatch_calls.py) uses the [data placement](../RE-005-i3912-action-dispatch-data/README.md)
packet's unlinked sections and arm layout. The five alternate Rust
dispatchers agree on the called symbol for each index. For the other six
the symbol association is an inference from that same variant index. The
six have 90 calls each, the five have 92. Field offsets are from the start
of the FDE, at the first displacement byte after E8. Addresses are ELF VAs.

1. Select 340 distinct symbol and compiler digest pairs from the
   [alternate Rust archive](../RE-010-alt-action-serializers/README.md).
   Use the compiler bytes, length, fields and symbol references. Discard
   child addresses, prior basis and caller labels. Require identifier
   literals totaling at least two bytes, except for the library unit
   serializer with at least 128 fixed bytes. Exclude bodies starting
   with a jump-table reference. The checked-in Rust objects were replayed.
2. Overwrite all 11 complete dispatcher extents in memory, first with
   00, then independently with FF. Search same-size FDEs for agreement
   on every fixed byte, every referenced literal and every internal
   jump table. The 706 symbol/FDE matches include copies. The search
   takes no target child positions from the archive. Require both runs
   to produce the same families, candidate lists and proofs.
3. For each 92-call dispatcher, follow a matching MultiSigAction through
   a matching MultiSigPayload back to Action. Two paths also use a
   serialize_entry adapter at each step. The outer serializer's
   serialize_struct call identifies one of five JSON families. For each
   90-call dispatcher, find at least two other FDEs calling both the
   dispatcher and the same MessagePack write_str instance. These yield
   six different writers. E8 pattern hits are candidates only. Decode
   direct branches from the FDE start, including E9 tail calls in adapters.
4. A child must have the arm's Rust symbol and one family. A direct
   serialize_struct or write_str identifies most. For a struct or enum
   helper use the first known string writer in instruction order, or
   the first direct external callee shared with a JSON serialize_struct.
   Unit serializers and their family’s enum helper share the first
   external callee. These are placement inferences specific to this image.
   For example, `0x2612010` calls both `0x25e8750` and `0x25e8bf0`.
   Only the first identifies the writer for the outer tag. The report
   gives each proof's compiler digest, branch field and destination.
5. For the six MessagePack MultiSig arms, the disjoint recursive
   callers contain RIP-relative LEAs for contiguous multiSigUser,
   outerSigner and action strings in that order. Five appear to encode
   the payload inline. The sixth payload, `0x3d2fb50`, has two outside
   E8 callers. Only `0x3c26bf0` matches the
   [467-byte tagged Rust section](../RE-005-i3912-multisig-tagged-rmp/README.md)
   outside its [compiler fields](../RE-005-i3912-multisig-rmp-link/objects.json).
   The other, `0x3c27530`, is the untagged path. Absence of a direct
   caller cannot exclude indirect references.
6. Keep only unique addresses. After both predictions finish, load the
   previous links and check each displacement against #115. The existing
   SpotUser call at `0x2bce570+8752` agrees. All 678 new destinations
   fail when shifted individually by eight bytes. Tests also restore
   every previous digest, corrupt the MultiSig keys and child templates,
   and reject missing, duplicated or malformed fields.

| New placement basis | Fields |
| --- | ---: |
| Direct tagged struct helper | 337 |
| Direct string writer | 271 |
| Via a struct helper | 9 |
| Via a variant helper | 40 |
| Shared first callee of a unit and variant serializer | 15 |
| Recursive MultiSig keys and wrapper | 6 |

## Negative results and replay

A symbol and string writer alone gave five wrong addresses for
ValidatorL1VoteAction. Those inner enum matches have a table as their
first relocation. The [regression test](../../../tests/test_action_wire_dispatch_calls_115.py)
repeats the failed rule on that arm. All eleven copies of the arm stay
masked. Across the dispatchers 314 sites have no qualifying candidate
and seven have two. Both alternatives are retained for each tie. This
establishes only the listed call operands. It does not establish unique
Rust types, identities for whole callees, component boundaries or the
component identity gate.

Registering this successor blocked three existing replays. The original
dispatcher required its prior entry, Wave 1 hashed later links, and the
data regression compared the source digest to the earlier archive.
The failures are in the log. Each now recognizes this particular
successor and verifies its retained previous entry. The new tests
reverse the added calls and compare the exact previous digests. No
historical compiler archive, comparison or log changed.

## Reproduce

From the repository root with cached Python dependencies, system NumPy
and Capstone and the offline Cargo cache:

```sh
export CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
libs=$(uv run --offline --with pyelftools==0.33 python -B -c 'import elftools,pathlib; print(pathlib.Path(elftools.__file__).parents[1])')
export PYTHONPATH="$PWD/tools:$libs"
c=research/work-items/RE-005-i3912-action-dispatch-calls
a=research/work-items/RE-005-node115-action-serialize-dispatch
out="$PWD/work/aw16/next115/dispatch-link/serde"
make doctor
make reproduce
python3 -B research/work-items/RE-010-alt-action-serializers/rebuild.py
bash "$a/build.sh" "$out"
python3 -B "$a/verify.py" --build-dir "$out"
python3 -O -B research/work-items/RE-010-i3912-action-wire-relocations-wave1/rebuild.py --double-build --stage
python3 -B "$c/dispatch_calls.py"
python3 -B -m unittest -v tests/test_action_wire_dispatch_calls_115.py tests/test_action_wire_dispatch_data_115.py tests/test_action_wire_action_serialize_dispatch_115.py tests/test_action_wire_i3912_relocations_wave1_115.py tests/test_action_wire_i3912_serializer_2bcbbf0_115.py tests/test_alt_action_serializers_115.py tests/test_action_wire_reuse_callee_audit_115.py tests/test_action_wire_multisig_rmp_link_115.py tests/test_action_wire_multisig_outer_writers_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-trading-action-serialize/Cargo.toml
cargo +1.95.0 clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
(cd "$c" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
