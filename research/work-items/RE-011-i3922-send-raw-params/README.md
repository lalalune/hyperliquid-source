# RE-011 · #3922 · Named bytes argument of eth_sendRawTransaction

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice A, bx_kg44v4m7_agent-4. New code is MIT. Upstream crates retain
their licenses.

## Scope

The Batch 10 request poll calls 0x16ffb20 at 0x16b3f57 on the object
path. This packet compares the entire 343-byte FDE ending at 0x16ffc77.
It is a serde_json specialization for a locally defined request type.
The registry assigns its bytes to the dependency. The concrete
first-party visitor and component identity remain open.

## Static observations

The wrapper initializes the reader scratch space and calls 0x1707920
at 0x16ffb6c. On success it scans the remaining input. The immediate
0x100002600 selects tab, LF, CR and space. A non-whitespace suffix leads
to error tag 22 and 0x16ffc80, then the indirect release at slot +32.
The visitor also calls 0x16ffc80 at 0x1707993.

The object decoder has two field-name loads at 0x1707d42 and 0x1707f23,
both pointing to "bytes" at 0x47e5b2. The reference at 0x1707ef2 loads
0x640bf58, whose relocated pointer and length identify "struct ParamsObject
with 1 element". The verifier follows the compiled wrapper's actual
deserialize_struct relocation into the selected function. It reads both
field references and the type description through their object relocations.
Changing the field to "payload" leaves all 343 wrapper bytes and the
destination checks unchanged. Comparing the visitor literals rejects it.

## Rebuild

Use Python 3, pyelftools, Cargo and rustc 1.95.0 on Linux x86-64.
The verifier copies the sibling JSON result harness manifest and lockfile
into a temporary directory. It selects bytes 1.11.1 offline and verifies
the entire resulting lock digest before the locked build. Dependencies
include serde_json 1.0.154, alloy-primitives 1.6.1 and tikv-jemallocator
0.6.0. The comparison uses Rust 2021, -O, overflow checks, 16 codegen
units, ThinLTO and saved objects. No node or comparison executable runs.

```sh
p=research/work-items/RE-011-i3922-send-raw-params
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild
python3 -m pytest -q tests/test_evm_rpc_i3922_send_raw_params_115.py
```

With the sibling lock's bytes 1.12.1 the wrapper was 346 bytes and
passed a value to the release function. The 1.11.1 rebuild passes an
address and matches 324 bytes raw, all 319 outside six unplaced disp32
fields, and all five exception ranges and landing pads at 0x196e60.
Five distinct symbols map bijectively to five destinations. No direct
literals or switch tables occur in the wrapper. Seven corruptions fail.
See records.json for raw differences and offline.log for both runs.

## Limits

The target's exact source versions remain inferred. The visitor is
3,797 bytes here versus 1,973 in #115. A separate probe adding a second
derived record with Bytes and u64 fields reduced it to 1,939 bytes,
with remaining differences around error cleanup. Neither has credit.
The next step is to resolve that cleanup and all references inside the
visitor. The indirect Bytes vtable, other helpers and CFI are outside
this comparison.
