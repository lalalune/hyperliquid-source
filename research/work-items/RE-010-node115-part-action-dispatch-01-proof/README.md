# RE-010 #3924 direct display-name key resolution

Worker part-action-dispatch-01, action-dispatch. Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Validation base 60903ab09f9b391b119211d42f43c56793bb2669.
Independent MIT Rust in src/node115-display-name-decision/direct/lib.rs.
The parent decision crate is the only path dependency.
The parent no_std unit has no Cargo dependencies. Its four existing tests
include frozen vectors from RE-010-display-name-path-115. The old classify
requires a rejection boolean. The new classify_direct derives it for the
direct route and reuses classify. Two new tests cover precedence and equality.
The separate display-name-state implementation supplies no dependency here.

## Observations

offline.log records linked VAs, indexed .eh_frame extents and body hashes,
selected bytes and Capstone disassembly. Router call 0x2bdaf5c reaches
0x2c08600. Direct call 0x2c08a0d and nested wrapper call 0x239228d both
reach 0x2c76380. The prior check examined here precedes the direct call.

* 0x2c08627 calls 0x2a8ab70. Tag 1 selects 16+4 bytes at scratch+1
  and jumps over fallback. Otherwise the original key initializes the second
  key. Zero count skips lookup. A singleton compares 16+4 bytes by combining
  SIMD equality masks (movd zeroes upper lanes).
* Larger counts go through 0x4717440 and 0x3ed25b0. Candidate rows use
  index times 48, source at +8. A matching mask returns eax=1 and index
  in rdx. The caller checks the low bit and unsigned bound before reading
  16+4 bytes at +28. There is no further lookup of that destination.
* Two 20-byte memcmp searches use r12 then rsp+32, restarting from the
  saved root. Equality converges at 0x2c0885a and returns tag 15, word
  288, bypassing the later length guard at 0x2c0890a (101 gives 344).

## Interpretation and limits

Preferred, fallback and rejected are inferred roles. Valid unique rows and
sorted rejected keys model logical membership. Linear fallback search and
binary search replace native hashing and tree traversal. Helper output and
duplicate status remain inputs. Principal identity, helper internals, invalid
containers, later gate failures, nested key selection, ABI, mutation and
runtime behavior remain open. No byte identity, masks, registration or gate
credit claimed. The catalogue already lists the direct handler and nested
wrapper. Core 0x2c76380 is a lead only.

## Replay from repository root

Run on Linux AMD64 with Python 3.12, Capstone 5.0.7, GNU readelf and Rust 1.95.0.

```sh
make doctor
make verify
p=research/work-items/RE-010-node115-part-action-dispatch-01-proof
python3 "$p/verify.py" > work/display-direct.log
diff -u "$p/offline.log" work/display-direct.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
(
  set -e
  cd src/node115-display-name-decision
  cargo +1.95.0 test -j2 --offline --locked
  cargo +1.95.0 test -j2 --offline --locked --release
  cd direct
  cargo +1.95.0 fmt --check
  cargo +1.95.0 test -j2 --offline --locked
  cargo +1.95.0 test -j2 --offline --locked --release
  cargo +1.95.0 clippy -j2 --offline --locked --all-targets -- -D warnings
)
```

An initial in-place extension failed make verify because a prior manifest pins
all four parent files. Restored them and isolated the extension in direct/.
rust.log contains the crate checks. Initial development builds failed on a
missing test import and an unavailable slice method in the probe, both fixed.
The verifier flips the actual JNE opcode to JE in memory after authentication
and requires local rejection. It compares optimized Rust output against a
static model using decoded row offsets and result immediates at length 101.
21 source variations (exact or one changed byte), four row configurations,
two helper tags and eight rejection subsets give 1,344 cases including
repeated empty-row inputs. All agree (846 prior, 498 length). Only the
independent Rust runs. This is a model comparison, with no captured execution.
