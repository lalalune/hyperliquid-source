# RE-007 #3920 · Binding the PerpDex book append on #115

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f9da05f51bbdb6ffc24375b003743eac78660f8a. MIT. Static offline analysis.

## Evidence

Change types: non-ui

Proof of change: The register-asset probe used a stand-in make_book that
panics or unwraps None. Its 114-byte push at [0x3f10940,0x3f109b2) had
22 raw differences. append.rs connects Vec::push to an empty Book
projection using the earlier m-dex-registry-a index layout, the Half and
Level layouts from RE-001-core-adapters-38ed080 and the repository L1Map.
The object reproduces the prior caller SHA. verify.py predicts all six
four-byte fields without using that caller's operands for placement.
The raw object remains 92/114 equal, 90/90 outside RELA. No masks or
text patches. Coordinator candidate for **placement evidence** on existing
node115-fp-dexreg-push-book-3f10940 only. No new aligned window.

Test results: On Boat, make doctor passed. make verify failed before edits
at verify_packets.py with a packet digest mismatch for
src/node115-agent-erase-state/nonce.rs. Isolated checks below passed.
Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0
(59807616e, LLVM 22.1.2). No captured code executed. Full suite,
hosted PR checks and integration are with the coordinator.

Runtime logs: [offline.log](offline.log) records object and target bytes,
ELF relocations, helper hashes, predictions and controls. MANIFEST.sha256
covers the other four packet files. Replay from the repository root with
the existing work/index/node-115-fde.tsv.

```sh
set -eu
p=research/work-items/RE-007-node115-close23-dex-registry-proof
python3 "$p/verify.py" > work/close23-append.log
cmp "$p/offline.log" work/close23-append.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier compiles with
`rustc +1.95.0 --edition=2024 -O --crate-type=lib --target=x86_64-unknown-linux-gnu --emit=obj "$p/append.rs" -o work/close23-append.o`.
Only the append and constructor excerpts are logged. There is no Cargo graph.

## Observed placement and control flow

All addresses are linked VAs. register_asset at 0x38b3f90 calls push
at 0x38b4230. We check actual pcrel FDE ranges and disassemble the
caller, append, constructor and peers. For each object PLT32 or GOTPCREL
record the predicted signed displacement is destination + addend (-4)
minus field VA. The GOT destination is the slot itself.

| Offset | Destination | Independent evidence |
|---:|---:|---|
| 19 | 0x38cca40 | Only one of 96 indexed 477-byte text FDEs calls the registered TLS slow path, IndexMap cleanup, paired Half cleanup, resume and cleanup panic in that order. The other book at 0x23e6390 uses different local helpers. |
| 37 | 0x64e6010 | Peer 0x389bb11 grows then jumps back to the 288-byte append loop at 0x389ba50. RELATIVE resolves to grow_one 0x43bce50 with alignment 8 and size 288. |
| 65 | 0x64df508 | Same loop loads r15 at 0x389ba34 and calls it at 0x389ba6c. GLOB_DAT names memcpy. |
| 96 | 0x3f45b50 | Separate call at 0x4119481 and registered foundation Book drop comparison. |
| 104 | 0x63f0a50 | Peer 0x389bc1b and PLT jump to JUMP_SLOT 0x64ee178 naming _Unwind_Resume. |
| 110 | 0x64df4c0 | Peer 0x389bc20 and RELATIVE to registered panic_in_cleanup 0x1680cab. |

The capacity branch bypasses growth at +41. The 32-byte LSDA matches
the object, corroborating the earlier cgu-unwind packet. Growth unwinds
to the temporary's drop at +87, whose failure routes to +108. Flipping
the growth pad to +86 (RET) fails the routing check. Substituting the
real alias slot 0x64e6050 fails the displacement check even though the
helper address stays equal. These checks bind the previously compared
calls to their exact placements. They do not imply global uniqueness
of a helper from its semantics.

## Scope and remaining uncertainty

The older ownership TSV includes shared Location callers. Fourteen of
the sixteen suggested unregistered starts are classified as other callers
by dex-registry-function-inventory/inventory.json. The remaining two
(0x57ccb40 and 0x57ccf00) have mixed assets evidence in the older TSV
and are absent from that newer decision set. None of the sixteen has a
current aligned window. A source Location alone cannot assign them.

At the base revision the newer inventory's own-type, caller and copy
decisions give 571 candidate starts. Subtracting the catalogue's 565
first-party DEX starts (654,946 bytes) leaves 0x1c31270, 0x1e14ba0,
0x23e6390, 0x38cca40, 0x3c48b40 and 0x4ae7bd0. The inventory counts
0x38cca40 as registered but byte-coverage lists only an extent mismatch.
This is a reconciliation of that candidate set, not a full denominator.
Reproduce the set difference on the base with Python from repo root.

```python
import json
rows = json.load(open("research/work-items/RE-007-node115-dex-registry-function-inventory/inventory.json"))["rows"]
windows = json.load(open("research/catalogue/byte-coverage.json"))["windows"]
owned = {r["start"] for r in rows if r["decision"] in ("registry", "registered:dex-registry")}
aligned = {r["start"] for r in windows if r["component"] == "dex-registry" and not r.get("dependency")}
print(len(owned), len(aligned), sorted(map(hex, owned - aligned)), aligned - owned)
```

The constructor identification is an inference from shape, helper group
and caller. The two words reach +264 and +272 in RDX, RSI order, with
zero at +280. The new library build emits 467 bytes versus 477 and uses
TLSGD and a separate random-keys call. The prior 476-byte comparison
stands. The projection does not establish payload types, the market,
the full constructor CFG, or byte identity of its cleanup, TLS, data and
transitive callees. No module-wide code/data or whole-ELF claim.
Mapped, built and behavior remain accepted, identity stays open (3/4).
