# RE-001 | Inlined lock acquisition and worker policy

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` with integrated
Foundation changes. Static analysis only. No captured code runs.

## Can the same policy explain the large release callers?

[Release](../RE-001-node115-foundation-lock-release/README.md) identifies
435 direct transfers in 150 FDEs. The [worker](../RE-001-node115-foundation-lock-worker/README.md)
and [acquisition](../RE-001-node115-foundation-lock-acquire/README.md)
checks recover the worker TLS read with its message and the collector call
with both adapters. Of the 145 worker checks, 140 are in FDEs larger than
2,000 bytes containing the acquisition code. The [verifier](verify.py)
checks these boundaries and compares each eligible complete function to
the rebuilt specializations of [LockId::track](../../../src/node115-base/src/lock_id.rs).

| Bytes each | Matches | Bypass / tracked application transfers |
| ---: | ---: | --- |
| 2,341 | 2 | call / call |
| 2,359 | 6 | tail jump / call |
| 2,361 | 3 | tail jump / call |
| 2,401 | 1 | tail jump / call |
| 2,408 | 29 | call / call |
| 2,418 | 3 | tail jump / call |
| 2,509 | 14 | call / call |

At 0x232e36d the caller clears ECX and passes the location for
evm_rpc/src/evm_store.rs line 627 column 32 in R8. At 0x29ba3d0
the lock flag controls the bypass. The tracked arm checks the held
stack, collects ordering violations, pushes, checks worker policy,
invokes the application and pops on return or unwind. The two
application transfers agree on one destination in each wrapper.
The 58 wrappers have 57 distinct application destinations. Scanning
.text for direct E8 references and decoding the containing FDEs
finds 61 calls in 55 functions. All clear the worker exemption flag,
47 with info_server/src/abci_state_info_handler.rs locations.
This identifies call-site settings without assuming that the thread
was a worker or that detection was enabled at runtime.

The two 2,341-byte scopes at 0x29b30c0 and 0x29c15b0 both call
0x2a35070 and return zero. The former gets its location through
0x2502740, which passes RCX through and captures the path and line
separately. The call at 0x2a2d8ec loads 0x6445070, evm_rpc/src/evm_store.rs
line 155 column 37. Its 58-byte forwarder matches with the call to the
same rebuilt specialization. At 0x29b9a90 the worker exemption and
location arrive in ECX and R8. The operation only consumes the first
pointer. At 0x29cc120 the tracked path preserves RAX and XMM0 across
the release call. The caller at 0x2a04121 stores both results.
The driver models the last case with a u64 and f64 pair.

## Comparison limits

The [driver](driver.rs) supplies ABI probes, two source locations, and
a real rayon-core 1.12.1 worker predicate. Retaining the insert and remove
function pointers keeps alloc code in the two-unit ThinLTO compilation.
The comparison is sensitive to inlining. A different partition can inline
the entire wrapper into the driver. Payload types, names and bodies remain
open. The [records](records.json) retain the probe bytes and linked payload
hashes, alongside all 140 outcomes. Neither callers nor payloads receive
credit here.

The [rebuilt code](rebuilt.hex) has 121,683 of 140,532 bytes equal before
normalization. All 121,276 bytes outside relocation fields and checked
GOTTPOFF initial-exec to local-exec rewrites match. The verifier binds
the 4,466 operands including seven held-stack TLS accesses at -0x1180
and one worker slot at -0x488 per wrapper. Rust borrow sites use source
tokens and explicit target coordinates. Sixteen supporting bodies compare
separately. The allocator and TLS registrar are bound through their GOT
entries. No transitive identity is inferred.

Eight collector symbols have identical 509-byte code and relocations in
this build. They differ from 0x2343b10. The separate acquisition build
reproduces that 525-byte target and is rechecked here. Twelve owned
capture probes differ at offsets 31 and 32, testing against one with JNE
instead of zero with JE. The probes are excluded along with the other
70 unresolved large scopes. [Offline logs](validation.txt) include the
opcode, displacement and broken payload pair controls. Foundation identity
remains open. New code is MIT. Dependency licenses are unchanged.

## Offline replay

Use fresh directories with the pinned dependencies cached locally.

```sh
p=research/work-items/RE-001-node115-foundation-lock-scopes
for rep in a b; do
    w=work/lock-scopes-$rep
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$w/${pair%:*}" cargo +1.95.0 build --release --locked --offline -j2 \
            --manifest-path "research/work-items/RE-001-node115-foundation-${pair#*:}/Cargo.toml"
    done
    bash "$p/build.sh" "$w/out" "$w/rate/release/deps" "$w/rayon/release/deps"
    python3 -B "$p/verify.py" "$w/out"
done
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-base/Cargo.toml
```
