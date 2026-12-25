# BookFlags signed field, RE-010 #11389 and #3919

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of two complete function extents using Rust 1.95.0 ThinLTO.

| #115 FDE start | Bytes | Raw equal | Unplaced fields | Equal outside fields | Constants equal |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x3699620` | 1,134 | 979 | 45 | 954/954 | 18/18 |
| `0x37ba570` | 193 | 164 | 8 | 161/161 | 2/2 |

## Observations

At caller offset 461 the target loads the value at offset `0x128`.
The [previous build](../RE-010-p15-bookflags-abci-copy/) computed its address.
In the new extract the single change is `8d` to `8b` at offset 462.
All 45 original relocation records including referents are unchanged. The
call with displacement at +474 resolves in #115 to `0x37ba570`. Its Rust
symbol names the signed field specialization found in the second build.

The callee references the three bytes `pma` at +23. Its +91 call resolves to
`0x41d5380`, a 474-byte [signed integer writer](../RE-002-node115-json-vec-integers-link/).
The new Rust reference here is `serialize_i64`. The 40-byte unreachable-code
message at +141 also matches. The adjacent location object at +148 and other
helper identities remain unproved. All 53 four-byte fields in the stored
objects are unplaced zeros. Only those exact ELF relocation fields are
excluded from the fixed-byte comparison. No bytes are transferred from #115.

## Two independent configurations

Both start from the earlier 22-field harness and use fresh scratch copies.
For the caller, marking `Formatter::write_i64` in serde_json 1.0.154
`#[inline(never)]` with itoa 1.0.19 yields the target load. That build's
field writer is **194 bytes**, one too long. For the field writer, the
unmodified serde_json with vendored itoa 1.0.11 and one additional JSON-only
signed scalar user produces the 193-byte extent. Its caller is **1,081
bytes**, 53 too short. These are compiler hypotheses. They leave the original
dependency graph, helper placement, unwind identity and combined build open.
No vendored or imported input changes. No gate changes.

## Evidence and replay

- Change types include an improved first-party comparison and a cross-check
  of the existing [foundation writer](../RE-001-pretty-pma-37ba570/).
  That separate specialization has identical 193 bytes and all eight
  field layouts. Only the caller is updated in the registry. The earlier caller remains in the registry as `prior_candidate`.
- [Offline log](offline.log), [object records](records.json) and
  [unlinked code](bodies.bin). The first run identifies the build snapshot.
  A newer checkout checked registration and corruption controls.
- The original registry test expected the former body to remain active.
  It now checks the new body and reruns the prior assertions on the preserved
  candidate. The global census also failed on four existing partial action
  and pair-set rows. It binds the size, raw counts, relocation span and the
  complete residual-offset digest for each. None earned match credit.
- Run the commands from the repository root. Only independently built
  objects are inspected. Rebuilds use empty Cargo homes and the existing
  dependency licenses apply. Compiler path-specific crate disambiguators and
  private ThinLTO suffixes are removed from symbol names for comparison.

```sh
python3 -B research/work-items/RE-010-node115-bookflags-signed-entry/rebuild.py --rebuild
python3 -B tools/byte_window_overlaps.py
python3 -B tools/run_tests.py --only test_node115_bookflags_signed_entry.py test_bookflags_abci_copy_115.py test_first_party_byte_census_115.py
```
