# RE-002 #3929 — once_cell header hash callbacks on node #115

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Comparison base `98827506961288d8db81c904c03a5038cb9adc07`.

## Evidence

Change types: non-ui

Proof of change: Three direct caller samples lead through three 71-byte
initializers to distinct vtables. Both pinned public releases reproduce all
594 bytes across nine complete FDEs after binding 12 object relocation fields.
The base byte catalogue already covers the three initializers and the middle
FnMut closure. Five nonoverlapping candidates remain for coordinator review
(316 bytes, 296 equal before binding). No registry or milestone changes.

| Direct call | Initialize | Vtable | FnOnce shim, 62 bytes | FnMut, 65 bytes |
|---|---|---|---|---|
| 0x16c050a | 0x172dfc0 | 0x640dbb0 | 0x1725ff0 | 0x172e010 |
| 0x176b9ec | 0x176eca0 | 0x6410878 | 0x176d460 | 0x176ecf0 (registered) |
| 0x43058d7 | 0x43ccd70 | 0x6487df8 | 0x4354360 | 0x43ccdc0 |

Test results: Run these commands from the checkout root on Linux AMD64 with
Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc +1.95.0, the existing
work/index/node-115-fde.tsv and both crates.io archives in Cargo's registry
cache. Archive SHA-256 pins and the full compiler revision are checked in
verify.py. Builds use rustc directly, one at a time, with edition 2021,
-O, std and alloc. No crate build scripts or captured code execute.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-once-cell-proof
python3 -B "$p/verify.py" > work/once-cell-replay.log
cmp "$p/offline.log" work/once-cell-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records the matching runs, raw
difference offsets, ELF destinations and rejection of two independent byte
flips per build, one in the GOT displacement and one in the tag store.
The comparison uses no masks.

## Observations and interpretation

The verifier checks the indexed start and extent against the signed PC-relative
start and range in each selected ELF FDE. It decodes from the sampled caller
starts, checks the direct calls and verifies straight-line callback bodies
through return. In each initializer the object PC32 field at +51 addresses
the table and GOTPCREL at +62 addresses 0x64e2260, relocated to 0x5baafe0.
The object table header (null drop, size 24, alignment 8) matches the ELF.
Object absolute slots +24 and +32 correspond to ELF RELATIVE destinations.
Only +32 is observed dispatched here, at 0x5bab069. The +24 shims are present
without a demonstrated invocation.

All six bodies clear the captured pointer slot, call through 0x64df880,
write tag 1 followed by 32 bytes and return true. The GOTPCREL field starts
at +27 in the shim and +26 in FnMut. Each signed displacement is recomputed
from the binding address, object addend and field VA. The GOT relocation
resolves to 0x1426dc0, checked against the 470-byte body digest from
node115-w3-thinlto-vendored-crates-1426dc0. Its Header::hash_slow name and
the header hash cache interpretation rely on that prior attribution and the
registered 0x176ecf0 example. The probe supplies an opaque reference and an
external Rust ABI hash declaration. It does not reconstruct Header or the hash
algorithm. The dispatch tests AL, sets state 2 on success and calls the same
guard drop on normal and cleanup paths. Two guard LEAs reference the
imp_std.rs locations. Other wait branches and helper bindings remain outside
this comparison.

## Source identity limits

RE-002-node115-vendor-inventory and RE-002-build-provenance correctly report
two unversioned z_vendor paths, first at file offset 0x434bae. The capture has
no literal z_forks/once_cell/ path. Five relocated source records sharpen the
comparison against the MIT OR Apache-2.0 once_cell archives. Both agree at
imp_std.rs 155:9 and 161:54. Three lib.rs records point to 1321:25, consistent
with the sync Lazy poison panic in 1.21.4. In 1.19.0 it occurs at 1311:25.
This line mismatch weighs against unchanged 1.19.0 despite identical callback
code. No exhaustive release search, private patch exclusion, exact Cargo lock,
feature set, LTO choice, runtime behavior or whole-crate identity follows.
