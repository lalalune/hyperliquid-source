# RE-002 / RE-007 · DEX unwind records on node #115

Issues #3920 and #11364 cover the DEX inventory and its unwind comparisons. This packet adds a reproducible seven-row ledger in the format imported by `tools/unwind_registry.py`. The target is Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF virtual addresses. Only offline Rust harnesses are built. No captured code is run.

## Observations

[The binary inventory](../RE-007-node115-dex-registry-binary-inventory/unwind-open.tsv) recorded four padding differences and four missing verdicts at its snapshot. The compiler objects now match the range, complete call frame program including padding, common information entry, personality, exception table and type entries at seven of those addresses. [The comparison](results.tsv) covers 7,083 code bytes. Each body must also match the original unplaced Rust output and every byte outside its recorded relocation fields in #115.

| Function in the model | Addresses | Code bytes per function | Compiled frame digest |
| --- | --- | ---: | --- |
| Keys where word 9 of the value is nonzero | `0x22b2120`, `0x5aca0f0` | 813 | `6c889724cda4bb87` |
| Keys wrapped in `Some` | `0x22b2750`, `0x5acab10` | 789 | `2651ed7d84be5409` |
| Text check used by vote handlers | `0x25d5950`, `0x50bb630` | 599 | `639fc80986942bbf` |
| New perp DEX | `0x4469de0` | 2,681 | `568d731a612f3beb` |

The 16-digit record digest is the repository's identifier for the parsed record. Equality is checked field by field before calculating this identifier. Link-time personality and type pointers are compared by resolved name with `tools/unwind_compare_115.py`. No instruction or frame bytes are inserted into compiler output.

## Source and negative controls

The map model uses a ring and a tree, 8-byte keys, and a 176-byte value. The filter reads the word at value offset `0x48`, which is row offset `0x50`. The ring arm of the iterator exposes a pair of references. [Five native tests](tests.log) exercise empty, wrapped, all-rejected and growing collections, tree order and the difference between a zero key and a rejected row. The value and iterator names are inferred.

The anchor for each collector is its prior Rust output in [user-chain-collectors](../RE-007-node115-user-chain-collectors/) or [l1map-option-keys](../RE-007-i3926-dex-registry-l1map-option-keys/). A third unfiltered collection keeps the optional-key collector from being the last frame in the object. Without it that function has the same code but four extra no-op bytes in the call frame program (digest `962396bd5fc3e6d9`). In the [vote harness](../RE-007-i3920-vote-number-text/) the same difference occurs for `number_text` alone (digest `d1c3f67f609d7371`). A caller that checks two texts changes section order while preserving the original 599 compiler bytes. These are build choices, with no claim about the node's original module organization. Neither extra function receives window credit.

The [constructor comparison](../RE-007-i3920-create-perp-dex-placements/) supplies the fourth compiler object. The rebuild runs every recipe twice with Rust 1.95.0, ThinLTO, optimization level 3 and overflow checks for `x86_64-unknown-linux-gnu`. It retains the original probes' external call stand-ins. The replay reads [compiled records](compiled.json) and that packet's object record. [Offline output](offline.log) includes 887 rejected mutations of the call frame programs, common entries, exception tables, padding, ranges, personality or types.

`0x2703230` still has a different compiled extent. No gate, owner, helper or extra code match is claimed by this ledger. Ownership of the shared collectors and vote checks requires separate evidence.

## Reproduce from the repository root

```sh
packet=research/work-items/RE-002-i11364-unwind-sweep-dex-registry-3920
python3 -B "$packet/verify.py" --rebuild --controls
mkdir -p work/dex-registry-frame-tests
rustc +1.95.0 --edition=2021 --test "$packet/src/lib.rs" -o work/dex-registry-frame-tests/collectors
work/dex-registry-frame-tests/collectors --test-threads=1
python3 -B tools/run_tests.py --only tests/test_i3920_dex_constructor_and_unwind_115.py
```

New code is MIT.
