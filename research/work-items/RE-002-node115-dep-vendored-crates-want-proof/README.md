# RE-002 #3929 · Two want poll callers in Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `572e03b117fd1e41787b7f2e5fb08e672868310d`. This packet adds
the static comparison in verify.py, its offline.log, this explanation and
the checksum manifest. No registry or gate edits.

## Coordinator candidates

Upgrade these existing vendored-crates Map::poll rows in place. Both complete
FDEs compare without masks. The gain is 80 previously different bytes across
508 already counted bytes. No new extent or helper credit.

| Registry ID | Compiler differences | After external slots | After peer placement | Peer |
|---|---:|---:|---:|---|
| node115-w4-thinlto-vendored-crates-15cfb50 | 70 | 42 | 0 | 0x15d0530 |
| node115-w4-thinlto-vendored-crates-16d7640 | 66 | 38 | 0 | 0x16d7740 |

## Placement evidence

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) gives
want/src/lib.rs and [build provenance](../RE-002-build-provenance/provenance-115.json)
has no version in the path. The [prior link](../RE-002-node115-utf8-want-link/)
used MIT want 0.3.1 with try-lock 0.2.5. Its complete 274-byte poll matches
0x5d0df80 again. The only RELATIVE addend for that function selects GOT
0x64e05e8. The registered 0.3.2 alternative remains possible.

The [wave 4](../RE-002-node115-thinlto-wave4-census/) retained futures-util
0.3.31 compiler section matches the SHA-256 and all 18 ELF relocation
records by geometry and addend of map_poll in the independent
[TLS probe](../RE-002-node115-tokio-map-send-raw/local.json). That probe
supplies the symbol names. Its Hyper 0.14.16 attribution is a lead.
The node's two location records refer to z_forks/hyper-fork/src/client/pool.rs
at 507:29. Neither the fork contents nor the original build graph are recovered.
This is an offline replay of retained Rust 1.95.0 x86_64-unknown-linux-gnu
ThinLTO output (optimization 3, overflow checks enabled), with no fresh build.

The [external slots](../RE-002-node115-thinlto-external-slots-link/) supply
seven fields per body including malloc and unwind resume. Recheck the actual
partial images. For each of the other eleven fields use the want GOT above
and a disjoint 298-byte Map poll with the same guards shifted by eight bytes.
Check the peer and its 219-byte callback against their own compiler sections
outside documented fields. Pairing nearby code copies is a hypothesis tested
by the full comparison. No destination is read from the two tested callers.

* The peer's +116 call field identifies the pooled cleanup. Its +131 callback
  has two calls (+138 and +201) to the same normal result cleanup. The peer's
  two unwind fields (+261 and +280) agree on a different result cleanup.
  The registry labels the latter helpers as Option<Hyper Error> glue.
  The probe names Result<(), Hyper Error>. Shared code does not distinguish
  these types. The 243-byte and 238-byte pooled helpers also differ.
* Three message and location pairs come from peer LEAs. Check the exact
  literals, RELATIVE file pointers, suffixes and line/column tuples.
* Evaluate each four-byte PC32, PLT32 or GOTPCREL field as destination
  plus addend minus field VA. Compare separately from every intervening byte.
  The log includes the compiler hex, symbols, field predictions and prior
  difference offsets. No instruction stream is rewritten.

## Observed flow and interpretation

At +24 the tag check can skip polling. Otherwise +30 calls want with the
receiver at +48. AL=2 returns 1 without consuming the map. AL=0 selects
a null result. The other path allocates 24 bytes, clears the first word
and sets byte 16 to 5. Both completed paths drop the pooled value, set
receiver byte 104 to 2 and dispose of the result before returning zero.
These are consistent with Pending, Ready(Ok) and Ready(Err(Closed))
respectively. No private error variant name is established.

The actual PC-relative FDEs and LSDAs distinguish pooled cleanup failure
(landing +212 sets the tag) from the second cleanup entry (+229).
Both paths dispose of the result and resume unwinding. A further unwind
from those calls reaches +248. This validates observed edges only.
The other callers, unwind byte equivalence, helper equivalence and unique
source identity remain open.

## Checks

Run from the root with work/index/node-115-fde.tsv present. Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.32. Each comparison rejects a swapped
normal cleanup, a malloc GOT substitution and a corrupted pending branch.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-want-proof
python3 -B "$p/verify.py" >work/want-replay.log
cmp "$p/offline.log" work/want-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

On the tested base, `make doctor` passed. `make verify` passed artifact and
import verification then failed in verify_packets with
`Packet file digest mismatch: src/node115-agent-erase-state/nonce.rs`.
An earlier pre-sync run at f7af0efa5b reported a digest mismatch for
../../../tools/node115_lu_bintableinit_caller_6sites.py. Neither is touched.
No captured execution, hosted checks or full suite claim.
