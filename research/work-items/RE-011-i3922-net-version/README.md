# RE-011 · #3922 · net_version decimal response

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice C, base 97b951fa9b. How does the extra registration supply a
string response using the numeric network configuration?

## Evidence

- Change types: non-ui
- Proof of change: The previously absent callback at ELF VA 0x2cffb40..0x2cffd4c matches the [Rust adapter](harness.rs). [Records](records.json) preserve the FDE, hashes, raw differences, symbols, targets and exception table.
- Test results: Python 3.12, pyelftools 0.33 and rustc 1.95.0 on Linux x86-64. Two builds agreed. Reducing the buffer to 19 bytes changes byte +72. Truncation, opcode corruption, a missing relocation and the chain ID response encoder are rejected.
- Runtime logs: [Offline comparisons and crate tests](offline.log). No target execution.

```sh
d=research/work-items/RE-011-i3922-net-version
python3 -B "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

## Target observations

The LEA at 0x2e377fe supplies the 11-byte name at 0x6025cf. The call
at 0x2e37815 reaches 0x2cff400, whose LEA at 0x2cff468 selects descriptor
0x6450698. Slots +32 and +40 agree. The consuming slot +24 points to
0x2dd5170 and calls this same callback. The verifier compares that shim
as a witness only. Its release slot is 0x64e6ea8.

The callback reads a byte at allocation +16 and uses slot 0x64e2200 to
obtain the same configuration cell as [eth_chainId](../RE-011-i3922-chain-id/README.md).
The qword at +0x388 goes to slot 0x64e1ef8 together with a 20-byte stack
buffer. [Prior replay](../RE-011-node115-rpc-network-ids/README.md)
identifies the formatter as decimal. A negative returned length reaches
the allocation error path. A positive length selects allocation and copy.
The response builder at 0x22d16f0 receives tag 3 and length, pointer,
length. These operations support an owned string interpretation.

## Comparison limits

The [selector and formatting boundaries](spec.rs) are opaque. The direct
to_string experiment inlined digit generation and produced 690 bytes.
The measured adapter uses a separately compiled formatter interface.
The chain-id verifier supplies the static-replies RPC types, batch 4
locked allocator and batch 6 driver. Edition 2021, -O, overflow checks,
16 codegen units, ThinLTO. Only the unlinked callback is registered.
463/524 bytes agree raw and 460/460 outside 16 four-byte PLT32 or
GOTPCREL fields, bijective over 12 destinations. All 52 exception table
bytes agree. No jump table, literal or relaxation in the measured body.
The registration name is checked separately. No selector, formatter,
encoder, linked identity or full-component claim. No gate change.

## Slice C descriptor census

Run `python3 -B research/work-items/RE-011-i3922-net-version/dispatch.py`
with Capstone 5.0.7. [Dispatch records](dispatch.json) extend the
[log cancellation census](../RE-011-i3922-log-cancellation/records.json)
by 37 disjoint FDEs. They include all 28 registration wrappers, three
distinct closure drops and the two extra constructors, callbacks and
consuming shims. The original 89 candidates already include the core
callback and consuming slots. The forwarding path lies outside Slice C.

The 26 core descriptors share drop 0x2dd6d00, which jumps through
0x64e6eb8 to 0x5a8d150 on last release. The other two descriptors have
different 16-byte drops. For each, the constructor unwind, drop and both
consuming shim release sites use one slot.

| Method | Constructor | Closure drop | Slot | Resolved helper |
| --- | --- | --- | --- | --- |
| net_version | 0x2d0e980 | 0x2df6590 | 0x64e6ea8 | 0x5a8c0f0 |
| web3_clientVersion | 0x2d0e8b0 | 0x2df65a0 | 0x64e6eb0 | 0x5a8c0f0 |

Checking only the final helper would miss a crossed drop. The verifier
rejects exchanging either the drop or consuming slot. These edges earn
no additional window credit.

The live comparison uses the full registry including inline entries,
all listed shards, exact extents and body digests. On this revision,
126 candidates cover 96,127 bytes. The registry classifies 25 as
first-party (20,038 bytes) and 60 as dependencies (12,547 bytes).
41 candidates (63,542 bytes) are absent, including generic code. The
offline log lists them. This is a lower bound on dispatch-related code.
It neither partitions all helper ownership nor closes component identity.
