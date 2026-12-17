# RE-012 #3921: close the position coin field writer

Component: info-api, position/account response encoding. Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout: `301fb5981c30d48d8fd4f70b0536f67440e1f6bb`.
Initial main: `42a0081a4`; final fetched main: `c162a4ab1ecaa092dd566348d236dfde4fc0c585`
(inspected without merge). Existing source and prior
packets are unchanged. MIT analysis; public dependencies retain their licenses.

## Result

The prior account-links packet left the coin helper unequal. This packet
resolves **11 compiler ELF relocation operands** in the complete
`0x2ec25a0..0x2ec27b4` FDE: **498/532 -> 532/532 raw-equal bytes**, no masks.
This closes 34 previously unequal bytes of an already registered dependency
window, not new function coverage or a complete account serializer.
Latest main's `fp-action-wire.json` still held the unplaced candidate.
The helper is shared with Action serializers; info-api ownership is supported
by the ApiPosition call at `0x2f06b7c`, not merely a similar function name.

The existing MIT Action harness and licensed serde code produce the complete
unlinked body. Unlike a template with different payload call bindings, both
string calls here refer to the same compiled escaping symbol, and all six
reservation calls refer to the same compiled allocation symbol. The replay
checks actual ELF relocation types, offsets, widths, addends and referents
when supplied fresh build objects. Only those eleven recorded fields are
linked; no target instruction bytes are copied into the candidate.

## Observations, inferences and boundaries

Original coordinates are ELF VAs. Replay maps file offsets through PT_LOAD,
checks the full artifact digest and obtains actual FDE extents from
`tools/fde_extents.py`. It completely decodes the measured helper, disjoint
panic witness and position caller, validating each internal branch target.
The seed catalogue has no inferred-address seeds. Analysis is range-limited.

`observations.txt` preserves compact original instructions and data. The
helper writes the map separator, quoted key, colon and quoted value. The value
pointer/length are loaded from `+8/+16`; both key and value call escaped-string
contents at `0x2ecabd0`. This supports an owned string payload interpretation;
source-level type names are inferred, not recovered symbols. Six capacity
branches call RawVec reservation at `0x2ef3770`. The existing comparisons for
these helpers are rechecked over all 552 and 142 bytes, respectively. Those
694 bytes are prior evidence, not newly recovered code.

The separate map-entry FDE at `0x2ebb830` supplies panic literal, Location and
GOT bindings before the measured body is compared. Location `0x6460c08` has
RELATIVE pointer `0x449ad3`, filename length 59, line 641 and column 42 in
`z_vendor/serde_json/src/ser.rs`. GOT `0x64df730` relocates to panic FDE start
`0x1680e60`. This establishes the binding, not panic implementation identity.
Target instructions were inspected during research; this is not blind discovery.

## Replay and build

From repository root, no arguments, deterministic and offline:

```sh
python3 research/work-items/RE-012-i3921-info-api-rebuild-coin-helper/replay.py
```

Only ignored `work/worker42-coin-replay/` receives output; no tracked file is
modified. Python 3, Capstone 5.0.7 and pyelftools 0.33 are required. Inputs are
pinned in `inputs.json`, the compiler body by `compiler-record.json`, and
helper slices by `helpers.json`. The original recorded body remains in its
prior packet. `comparison.json` includes fresh-object referents without
stripping their symbol hashes; matching against the prior abbreviated record
strips only Rust hash/LLVM suffixes, never code bytes.

For two new offline compiler builds (two jobs maximum, sequential):

```sh
bash research/work-items/RE-012-i3921-info-api-rebuild-coin-helper/rebuild.sh
```

This uses unchanged existing Rust source, lockfile and vendored dependencies,
rustc 1.95.0 `59807616e`, x86_64-unknown-linux-gnu, opt-level 3, overflow checks,
ThinLTO, 24 CGUs and `-C save-temps`. No fixed path outside the repository or
network dependency lookup is needed for this one body. It builds the `shared`
harness but never executes it or the captured node. Existing work directories
are rejected instead of cleaned or reused. Exact observed checks and warnings
are in `validation.txt`.

## Controls and limitations

Replay rejects 532 individual byte mutations, 11 relocation shifts, four
boundary/extent changes and two substitutions of the unsigned-integer writer
for the escaping writer: **549 controls**. Positive checks cover full FDE bounds,
all instructions, caller identity, eleven compiler relocations and full helper
bytes. This proves the stated code correspondence and immediate bindings;
it does not substitute for live differential execution.

No gates, shared registries or existing implementation files change. Full
suite/catalogue checks remain coordinator-owned. Concrete account payload
integration, transitive allocator/panic implementation, unwind-program and
LSDA identity, and whole-ELF identity remain open. The next distinct question
is replacing abstract account serializer payloads with concrete independently
authored types and verifying their complete compiled call graph.
