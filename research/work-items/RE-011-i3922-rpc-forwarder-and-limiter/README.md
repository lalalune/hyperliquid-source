# RE-011 #3922 · Forwarded RPC responses and the expensive-call limiter

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
These four private callees of the EVM RPC component account for 1,950 bytes.
One is a first-party mutex constructor. Three are monomorphizations of published
crates. All observations are static. No node, probe binary, transaction or
network endpoint was run.

The two middle rows add 740 registry bytes. The first and fourth
supply independent caller and callee checks. Their existing registry
entries `node115-nr-dec24-w18-16eeaa0` and `node115-p02-raw-value-data-173ea10`
retain the original credit.

## What the caller passes

| Node FDE, end excluded | Direct call | Rust probe | Raw equal | Equal outside RELA | LSDA rows |
| --- | --- | --- | ---: | ---: | ---: |
| 0x16eeaa0..0x16eee4d | 0x175d1a1 | `ProfiledMutex::new` for a permit pool | 821/941 | 821/821 | 12 |
| 0x1700bd0..0x1700d8d | 0x174ab57 | `serde_json::from_str::<JsonRpcResponse>` | 415/445 | 409/409 | 5 |
| 0x17023b0..0x17024d7 | 0x174af02 | `jsonrpsee_types::ErrorObject::owned` with `Value` data and `String` message | 270/295 | 263/263 | 4 |
| 0x173ea10..0x173eb1d | 0x17023e6 | `serde_json::value::to_raw_value::<Value>` | 239/269 | 237/237 | 3 |

The [limiter constructor](../RE-011-i3922-limiter-tracker/README.md) at
0x175ceb0 places two handle/count pairs after 104 bytes of tracker state and
passes the resulting 136 bytes to 0x16eeaa0. Its third argument resolves through
0x640f7b8 to `evm_rpc/src/expensive_call_limiter.rs:53:23`. The wrapper derives
a site name, clones it for a lock ID, formats `profiled_mutex/{name}/acquire_all`
and creates an observer with threshold 1.0. The output contains a 144-byte mutex,
the lock at +0x90, the boxed name and callback table at +0xb8 and +0xc0,
the observer mutex at +0xc8 and an enabled flag at +0x358. The callback table
at 0x640b5d0 has size 24, alignment 8 and two entries pointing to 0x16eee50.
The probe checks all six words by role. It also checks the two adjacent halves
of the empty hash table and its control bytes.

The [transaction forwarder](../RE-011-evm-raw-forward-115/README.md) at
0x17480e0 calls the string deserializer with the response at RSP+0x170. The
deserializer handles the trailing-input error path and moves a 104-byte result.
The probe builds on the [untagged result](../RE-011-i3922-jsonrpc-result-deserialize/README.md)
using a flattened enum as the only stored field. The caller loads the 32-bit
error code from RSP+0x1d0 at 0x174aecb, exactly +0x60 from that result, and
passes a message and optional JSON data to the second codec. The external jump
table at 0x47e0ec selects tags 6, 5, 3 and 2 for codes −32603 through −32600
in order. Code −32700 selects 0, −32007 selects 1 and an unrecognized code
selects 7. Both links follow their own table and reach the same four relative
case offsets as the node. Present error data takes the direct call into the
third codec, which starts a 128-byte serialization buffer and shrinks it for
the owned raw JSON. The probe preserves that same-link call.

## Comparison and limits

[verify.py](verify.py) checks the SHA-256, parses each FDE via its CIE and
validates the four callers' FDEs and direct operands. It reads each complete
STT_FUNC from its own unplaced ET_REL section in a rustc object. These
unchanged sections are concatenated in [objects.bin](objects.bin).
There are 55 disjoint four-byte PC32, PLT32 or GOTPCREL fields, all zero
in the objects. No instruction rewrite, padding, linker relaxation or extra
mask is used. The raw total is 1,745/1,950. All 1,730 bytes outside the
220 field bytes agree. [records.json](records.json) retains the raw mismatch
offsets, target FDEs, actual GOT slots or direct operands, destinations and
linked symbols. [limiter.json](limiter.json) and [codecs.json](codecs.json)
preserve the object bytes, section identities, linker output and source FDEs.
The linker retains relocations for checking their positions and kinds. The
FDE comparison permits trailing zero CFI padding and requires equal decoded
LSDA call sites and retained action bytes.

Function equality outside the fields does not establish equality of every
callee. In particular, the source permit-pool drop is 162 bytes where
0x16e7320 spans 164. The profile uses the existing RE-012 observer model.
The codegen units emit two `Value` drops of 529 and 537 bytes for one target
at 0x17044a0 of length 417. Within each function, repeated references select
the same destination. The outer map visitor 0x1707010 and value serializer
0x173edc0 in this build span 1,912 and 2,137 bytes against 1,954 and 1,919
in the node. These helpers, the 15,486-byte forwarder, the exact original
field declarations and the whole ELF remain outside the claim. The 32-bit
code transfer alone cannot establish signedness. No milestone gate changes.

## Replay

From the repository root run the static check and focused tests with Python
3.12. The compiler extraction additionally needs pyelftools 0.32, Linux
x86-64, Rust 1.95.0 with LLVM 22.1.2, and the cached crates in both lockfiles.

```sh
d=research/work-items/RE-011-i3922-rpc-forwarder-and-limiter
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" --self-test
PYTHONPATH=tests python3 -B -m unittest -v test_evm_rpc_i3922_forwarder_and_limiter_115
```

Each build directory must be fresh. The first probe uses the repository's
[permit pools](../../../src/evm-rpc/src/permit_pools.rs), a
`TrackedFile<[PoolConfig; 2]>`, Tokio semaphores and the
[site-name specialization](../RE-012-node115-profiled-mutex-site-constructors/README.md)
of the [IP semaphore harness](../RE-012-node115-ip-semaphore-constructor/README.md).
The second uses serde 1.0.229, serde_json 1.0.154, jsonrpsee-types 0.26.1,
itoa 1.0.11 and the remaining pins in [Cargo.lock](harness/Cargo.lock).
It retains the prior probe's package name and compiles the primary crate
with six codegen units, ThinLTO, overflow checks and v0 symbol mangling.

```sh
export CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 CARGO_TERM_COLOR=never
d=research/work-items/RE-011-i3922-rpc-forwarder-and-limiter
for probe in limiter codecs; do
    for pass in a b; do
        bash "$d/build-$probe.sh" "work/$probe-$pass"
    done
    python3 -B "$d/verify.py" --extract "$probe" "work/$probe-a" "work/$probe-b"
done
```

The extractor requires identical captures from both compilations, including
linked addresses and hashes. Path or toolchain differences can affect linker
output. To inspect such a build, use `--write` only in a scratch checkout and
compare the resulting captures. The static replay uses the saved binaries'
function excerpts and the original node directly.

## Evidence

Change types: non-ui

Proof of change: Four complete FDEs previously absent from the registry at
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07` match independently compiled Rust.
The direct-name variant shrinks the constructor from 941 to 868 bytes.
Removing a separate `from_str::<JsonRpcError>` use shrinks the response parser
from 445 to 440 bytes. The checker rejects 26 corruptions covering opcodes,
extents, omitted relocations, redirected displacements, CFI, LSDA, the jump
table and callback layout.

Runtime logs: [Limiter builds and control](limiter.log),
[codec builds and control](codecs.log), [static replay](offline.log) and
[raw comparison records](records.json). Build paths are isolated Boat
workspaces. Existing unused-code warnings in the limiter probe are retained.

Test results: On the above base with this packet, both Linux x86-64 probes
built twice offline with identical output and the static replay passed.
The [focused tests](../../../tests/test_evm_rpc_i3922_forwarder_and_limiter_115.py)
exercise the manifest, caller links, unplaced bodies, controls and helper gaps.
The project-wide baseline verification separately reported a pre-existing
`tools/gossip_response_record.py` digest discrepancy.
