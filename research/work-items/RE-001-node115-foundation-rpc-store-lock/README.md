# RE-001 #3906 | RPC store update lock at 0x4f0f310

Foundation, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree d683f70021730c49f0e7d36a35607805d9c864c4. Static comparison of
one complete LockId::track instance. The RPC operation and nested destructor
are opaque in this build. No gate change.

## Which capture is dropped when tracking fails?

The [dispatch evidence](../RE-001-node115-rpc-store-update-dispatch/worker.gnu.txt)
shows the call at ELF VA 0x4fafd99 in 0x4faf9c0. It clears EDX, passes RSI
pointing at four words on the stack and loads the caller Location at
0x649f9d8 into RCX. Following the relative relocation yields
`node/src/consensus/rpc.rs:172:22`. The target's four diagnostic Locations
in [record.json](record.json) are in `base/src/lock_id.rs` at 73:43,
98:27, 108:43 and 115:74, consistent with the foundation owner evidence.

The .text FDE spans [0x4f0f310, 0x4f0fcd9). Its tracking bypass tail-jumps
to 0x4fbb300, also called on the tracked path. The cleanup at 0x4f0fc86
loads the pointer at capture +16. A zero first word skips freeing the
buffer. Otherwise the pointer at +8 in that allocation and the first word
shifted left five are passed to 0x635de30 via 0x64df4a0. In either case the
code passes the allocation plus 24 to 0x4f34080. The two outer deallocation
sites both pass 376, including the cleanup after that destructor unwinds.
[offline.log](offline.log) retains the caller setup, cleanup bytes, callee
prefixes, FDE, CFI and exception data.

[scope.rs](scope.rs) models a Box containing a Vec of 32-byte elements
and a 352-byte tail with a fallible destructor. The dispatch record associates
this branch with the block-hash store. The stride alone does not identify
the element, and the tail size includes possible padding. The two references,
caller pointer and opaque drop are ABI witnesses. The actual record type,
nested ownership and RPC body remain open.

## Build and checks

Run at the repository root with Linux x86-64 Rust 1.95.0, Python 3,
GNU sed and the cached dependencies of foundation-occurrences and
foundation-pool (both Cargo.lock files used offline). Only the compiler
and analysis scripts run. Neither node nor probe executes.

```sh
p=research/work-items/RE-001-node115-foundation-rpc-store-lock
out=work/re001-rpc-store-lock
bash "$p/build.sh" "$out"
python3 -B "$p/check.py" "$out" > "$out/replay.log"
cmp "$p/offline.log" "$out/replay.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[build.sh](build.sh) uses the [sender probe](../RE-001-node115-foundation-lock-sender-scope/sources.py)
to generate the integrated lock-snapshot source and driver. It replaces
the sender scope with this capture and omits the owned String call. Keeping
that call in the exploratory boxed probe outlined the tracking logic
(537 bytes). The pinned comparison uses opt-level 3, checked arithmetic,
PIC rate rlib with 16 units, two driver units and ThinLTO. The first and
repeat rustc runs agree on symbol, bytes, fields, data, LSDA and CFI.
Only the post-ThinLTO scope is retained in body.bin.

* 1/1 relocation-qualified, 0/1 raw-equal. 2,177/2,505 bytes equal raw.
  All 2,157 bytes outside the 81 four-byte fields and eight checked
  three-byte GOTTPOFF instruction rewrites agree. All 160 LSDA bytes and
  all 87 FDE instruction bytes agree. The CIE and linked frame pointers
  are outside this comparison.
* [check.py](check.py) reuses the sender ELF reader and resolver. It
  checks relative slots, imports, consistent repeated symbols, diagnostic
  source tokens and constant contents excluding pointer fields. HELD and
  Rayon offsets are -0x1180 and -0x488. 78 operands share relocation kind
  and destination with that packet. The exceptions are offsets 143 and
  2102 to 0x4fbb300 and 2455 to 0x4f34080. Redirecting just the second
  operation to the destructor passes a displacement mask but fails the
  repeated-symbol check. Matching destinations leave callee bodies open.
* Halving only the Vec stride changes offset 2441 from 5 to 4. Adding a
  word to the tail changes offsets 2460 and 2484 from 120 to 128. Both
  controls retain the extent and field positions and fail the comparison.
  Entry, cleanup and last call opcode mutations fail. The last byte itself
  belongs to a RELA field, so its object placeholder mutation passes.

No claim about linker layout, complete relocations, vtables, runtime
behavior or whole-ELF identity. Next follow the cleanup at 0x4f34080
through its 0x4f33110 and 0x51dda90 calls to constrain the tail variants.
