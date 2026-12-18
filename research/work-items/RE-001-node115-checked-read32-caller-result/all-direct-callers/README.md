# RE-001 — checked-read32 direct caller result coverage (#115)

Component: foundation / serialization boundary. Target: Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision: `70754c8629248f91ff79f4f6d5ca65e1587cc93b`.

The existing checked-read32 packet identifies five direct calls to
`0x5821430`, but the caller-result packet covers only `0x4e182ed`.
This work validates the immediate tag decision and error propagation at all
five, and the next direct call on the three non-wrapper success paths.
It does not change either original packet or claim a complete call graph.

| Call site (ELF VA) | Helper output at | Tag 1 error destination | Outer discriminator | Non-error continuation |
| --- | --- | --- | --- | --- |
| 0x4e04ea7 | rsp | [0,32) | zero qword at +32 | 0x5824b60 |
| 0x4e182ed | rsp+0x28 | [8,40) | byte 1 at +0 | returns 32 bytes at +1 |
| 0x5434b3d | rsp+0x28 | [8,40) | byte 1 at +0 | returns 32 bytes at +1 |
| 0x5968dd8 | rsp+8 | [8,40) | qword 0x8000000000000001 at +0 | 0x4de6470 |
| 0x5ad0abc | rsp+0x28 | [8,40) | qword 0x8000000000000001 at +0 | 0x5825bb0 |

Each error copies helper output offsets [8,40); each non-error path first
copies helper output offsets [1,33). Some copied error bytes are unspecified
by the leaf. They are not asserted to be initialized and must not be treated
as a wire format.

The two 115-byte wrappers at `0x4e182e0` and `0x5434b30` have identical
bytes except for the four-byte relative operand of their direct call to the
same helper. These are two distinct FDEs and can share the existing logical
wrapper projection; this is not a Rust-to-native comparison. The three larger
callers demonstrably must not be treated as identical wrappers.

## Reproduction

Python 3.12.16; GNU objdump 2.44. All data accesses are static, no target
execution or network interaction. No inferred source was copied.

From repository root, after authenticating the artifact:

```sh
python3 tools/re001_checked_read32_callers_115.py --out /tmp/checked-read32-callers.json
cmp /tmp/checked-read32-callers.json research/work-items/RE-001-node115-checked-read32-caller-result/all-direct-callers/records.json
python3 -m unittest discover -s tests -p 'test_re001_checked_read32_callers_115.py' -v
```

The report retains the original FDEs, raw instruction bytes, section-relative
file offsets, call destinations and tag branches. Negative controls mutate
the actual call, tag test and selected result window in each caller, and
reject a window extending outside its owning FDE and a wrong target digest.

Boundary: the larger functions are only partially mapped, their next callees
remain opaque, and indirect calls are not enumerated. No original Rust source
type, complete decode, semantic ownership, equivalence or progress gate is
claimed. Next work: trace the next callees and identify the input provenance
of these reader states independently.

## Validation limits

The focused seven tests, the two original caller tests, and the eight original
leaf tests passed locally. The base reports one validated caller result;
the new report validates five, without changing the prior records.
All six entries checked by the artifact manifest matched SHA-256. Full
`make verify` and `make reproduce` stopped because the environment could not
connect to a GPG agent with the repository's no-autostart configuration.
`make catalogue-check` could not resolve progress evidence in this sparse
checkout. `timeout 20 make test` encountered missing unrelated work-item
fixtures and did not complete. These are not passing full-suite results.
This packet is nested under the original work item, not a new top-level item;
no catalogue inventory count or acceptance gate is changed.
