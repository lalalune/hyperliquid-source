# RE-010 #3919 · #115 batch question deployment preflight

Base 7f21f18d2f99514a8d8d5c84635931ecb883bada, Linux x86-64
artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Change and evidence

The existing RE-010-node115-exchange-outcome-deploy-limit packet lists nine
indirect calls. Three unregistered callers compute a variable charge.
`src/node115-exchange-outcome-deploy-limit/examples/batch.rs` implements their
common initial decisions and forwards the charge to the original Rust checker.
Cargo discovers this independent example without changing the default binary
or the manifest-pinned main.rs. No external crate dependencies. The existing
main.rs contains the L1Map model, checker and record_deploy build device.
The latter keeps the search out of line and makes no ledger-write claim.
Only this source, this README, verify.py, offline.log and MANIFEST.sha256 change.

| Caller FDE, end exclusive | Count call | Size test | Daily call |
|---|---|---|---|
| 2c5fa80..2c607db | 2c5fc92 | 2c5fcb7 | 2c5fcfb |
| 55db650..55dc2a2 | 55db85f | 55db881 | 55db8c2 |
| 55dc2b0..55dcf02 | 55dc4bf | 55dc4e1 | 55dc522 |

The verifier reads the indexed .eh_frame records themselves (signed PC-relative
start, range, CIE back reference), decodes the FDEs and checks branch destinations,
selected peer instructions, literals and calls. See offline.log for the central
instructions and all three xrefs. The seed catalogue has no reference seeds.

## Observations in branch order

* Unsigned request[+78] >= state[+b8] returns tag fa with that index.
  R12 loads request[+70]. R15 becomes R12 + 1. Later at 2c5ffc3..2c5ffd6
  the caller uses request[+68] and 48 * R12 to form an end pointer.
* The sum of state[+238] and R15 saturates on carry and may equal 1,000,000.
  Saturating state[+280] minus [+198] must exceed R12. State[+240] must
  be below 1,000,000 and [+288] must exceed [+1e0]. Each rejection selects
  a distinct static string under tag 191. Both [+b8] and [+a0] plus twice
  R15 must stay below 100,000. LEA and plain additions here have no carry branch.
* The 16+4 byte zero comparison skips the keyed count only. The nonzero path
  loads the pair at +170 and calls 3ddbac0. Its call at 3ddbb20 reaches
  3ebdf70 (see RE-007-i3912-l1map-book-collect). The fold steps by a0,
  skips zero tag at +78 and increments for a full 20-byte match at +79.
  Saturating [+278] minus that result must exceed R12. Failure selects
  "too many active outcomes for deployer" even when R12 also exceeds 100.
* CMP R12,101 / JB admits 100, otherwise tag 158. RSI becomes state+0xd8,
  RCX takes R15. RELATIVE slot 64e7e30 selects 3c0a180. Tag 1a2 continues,
  other results go to the copy and return path. Thus even zero rows consume
  one unit at this interface if earlier checks pass.

## Compiler comparison and limits

The new 515-byte Rust preflight has six PC32 string fields checked against
target literals and PLT32 references at +159 to a 163-byte sequential count
and +19f to check_deploy_limits. The log gives complete compiled hex and
ELF RELA records (types 2 PC32, 4 PLT32, 9 GOTPCREL, addends -4).
The sequential count retains an overflow panic path. The verifier follows
the actual daily symbol's PLT32 to its specific deque search instantiation.
Already registered 3c0a180 and 4554ae0 retain 461/476 and 435/455 raw equality.
All 35 unequal bytes lie inside nine four-byte relocation fields. Both
literal contents, the direct search destination and six memcmp references
through GLOB_DAT are checked. No machine code is linked by substitution.

Names are inferred from the literal errors, register use and prior fold work.
Capacity and optional keys project valid state. Input consistency, physical
layout, Rayon scheduling, caller error ABI, later validation and mutations
remain outside this model. The new code stops on daily success before the
caller continues. No full caller match, new registration, unwind equivalence,
runtime or gate credit. The three callers remain candidates for full builds.

## Replay from root

Use the prepared FDE index (if absent run
`python3 tools/fde_extents.py --release 115 --output-dir work/index`).

```sh
make doctor
make verify
CARGO_BUILD_JOBS=2 python3 -B research/work-items/RE-010-node115-exchange-outcome-deploy-limit/verify.py --rebuild
p=research/work-items/RE-010-node115-part-exchange-16-proof
python3 "$p/verify.py" >work/batch-replay.log
cmp "$p/offline.log" work/batch-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor and initial verify passed (39 imported files, 15,081 manifests).
Original rebuild identical, five negative controls rejected. The new verifier
runs cargo +1.95.0 test and rustc with --example batch --offline --locked -j2
--release --target-dir under work/ and --manifest-path pointing at the
assigned crate, with --test-threads=1 for tests and -C save-temps for rustc.
Five tests cover ordered capacity failures and exact fits, absent and
last-byte-different keys, active vs size vs daily precedence, empty rows
and zero address, and both map representations. Each caller's in-memory
input copy with the threshold changed to 100 must fail the decoded CMP
check independently of the digest. Only independently built tests execute.
