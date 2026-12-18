# RE-001 #3929 · Genesis account cleanup on node #115

Linux x86-64 ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 13462f74eb plus the [Genesis drop probe](../RE-001-node115-reth-genesis-drop/).
Foundation allocation, rust-core and rust-alloc dependencies. Do the accounts
in the genesis tree and the sorted state-root vector have compatible cleanup?

## Evidence

Both S3 empty-owner rows are complete .text FDEs. ELF VAs use exclusive
ends. The verifier decodes the caller, checks the call site and verifies
the FDE and LSDA pointers from the authenticated image.

* 0x5bd3290, the account map destructor reached by the Genesis probe,
  calls 0x5bd16e0 at 0x5bd3393. The guard [0x5bd16e0, 0x5bd1792)
  calls dying_next at 0x5bd1b30 twice in the code, stops on null,
  indexes values with stride 0x98 and drops the buffer at +80 by
  indirect dispatch at 0x5bd174c. The optional storage at +16 is
  checked on success and on unwind before calling 0x5bd2ab0.
* The state-root candidate 0x5bcf8c0 allocates 184 bytes per input at
  0x5bcf93c and calls 0x5bcf080 at 0x5bd033b on unwind. At 0x5bcf087
  this wrapper calls [0x5bcf590, 0x5bcf647). The vector destructor
  skips empty rows, advances by 0xb8 and uses the same two fields
  after a 32-byte key. The indirect call is at 0x5bcf5d1. On unwind
  it finishes the current value then handles remaining rows with
  0x5bcf010. This window does not include vector deallocation.

The Rust stand-ins use bytes::Bytes, a storage tree of 32-byte keys
and values, and an opaque optional payload. The order and offsets of
the dropped fields fit both paths. The address, hash, nonce, balance
and other non-dropping fields are layout hypotheses. The probe uses
no captured code. A separate ThinLTO trial of alloy-trie 0.9.5
state_root_ref_unhashed with this account shape gave 2,536 bytes
against 2,764 at 0x5bcf8c0. No credit for this caller.

## Reproduce

Linux x86-64, Rust and Cargo 1.95.0, Python 3.12.3, GNU ar 2.42,
Capstone 5.0.7 and pyelftools 0.33. From repository root run

```sh
p=research/work-items/RE-001-node115-genesis-account-cleanup
for d in work/accounts-a work/accounts-b; do
  python3 -B "$p/rebuild.py" --check "$d" >"$d.log"
  diff -u "$p/offline.log" "$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

The build uses the prior locked Genesis manifest to obtain bytes 1.11.1
and tikv-jemallocator 0.6.0 offline. It compiles act.rs as a separate
optimized rlib with overflow checks and 16 codegen units. No execution.
Use --record to produce accounts.bin and records.json and --register
to upsert through the repository helper before make catalogue.

## Results and limitations

Two builds agree. Both functions qualify, neither equals raw. Of 361
bytes, 330 match raw and 313/313 match outside twelve four-byte PLT32
or GOTPCREL fields with -4 addends. Both 36-byte exception tables match
in full. records.json lists every mask, symbol, destination and byte
difference. The three internal callees compare outside their own fields
as controls only. The verifier checks the resume import and the panic
slot's RELATIVE addend. In each window a one-bit instruction change,
a changed displacement, truncation and an LSDA mutation are rejected.

Vtable contents, nested helper relocations, CFI, linked placement and
original type names remain open. No gate claim. Next isolate the sort
and encoding differences in the state-root caller.
