# RE-011 #3917 · #115 bridge withdrawal tracker placement and cleanup

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base f9da05f51bbdb6ffc24375b003743eac78660f8a. Static offline work only.

## Evidence

The existing bridge wrapper at 0x44d83f0 already has 403/403 placed bytes.
Its call at 0x44d8443 reaches the shared row
`node115-i3917-tracker-start-3689150` [0x3689150,0x3689382).
The seed list is empty. The verifier parses actual .eh_frame records and checks
branch destinations. The linked Rust probe reproduces the catalogue's 520/562
raw match and 42 differing offsets. The earlier tracker packet checked
destinations from fields.json. Here the expected stream uses no such list.
All 518 fixed bytes and 44 independently evaluated field bytes agree.
Candidate for coordinator review of the existing l1-shared row, zero new text
coverage. This packet adds only this report, verifier, logs and manifest.

The verifier builds the existing RE-011-i3917-bridge-tracker-start/probe
Rust a3689150 (Tracker::start, local base dependency, ThinLTO) with saved
objects. proof.log retains the section, linked body, original target, symbols,
RELA and differences. Each four-byte expression is destination + addend minus
field VA, using PLT32 (4), PC32 (2) or GOTPCREL (9) as emitted. No masks,
binary edits or target operands feed the prediction. Roles follow probe
symbol order, sizes and literal data. Candidate peers were selected using
prior analysis, so this is a reproducible consistency proof, not blind discovery.

* Tracker add supplies the entry call. Two Entry::or_default peers supply tree
  and deque calls plus identical bounds references. Their strides are 3 shifted
  left five and 104 respectively. The two Rust tree symbols have sizes 448 and
  483. The registered 96-byte converter also calls a collector stepping by 96.
* The pair-map reader supplies BTreeMap drop. Following its iterator chain
  finds size 0x430 and offsets +0x420/+0x42a also seen in nested insertion.
  This supports the layout inference without establishing unique Rust types.
* Literal, Location, expect_failed and panic_in_cleanup use peer references
  or dynamic relative relocations. The target Location is base/src/l1_map/entry.rs
  64:17, the probe's is base/src/lib.rs 171:63. The unwind jump comes from
  the named PLT import. No claim of equal Location objects or helper bodies.
  For example, entry is 1017 vs 1229 bytes and drop is 201 vs 96.

## Unwind boundary

The object .eh_frame PC32 pair binds the function to its relocation-free
40-byte exception table. The target FDE at 0x11eeaa0 points to 0x2ba0ac.
All 40 bytes including padding match. The decoded call-site ranges show
that nested insertion at +0xb7 has cleanup +0x219, which calls map drop at
+0x21f and resumes at +0x227. The drop call has action 1 and landing pad
+0x22c calling panic_in_cleanup. Conversion at +0xd9 falls outside the first
protected range. This local cleanup does not establish caller rollback.

The owned src/node115-bridge-request-mutation crate uses std BTreeMap,
Key::from_native_prefix, FreshValue, apply and Stop::diagnostic. Its five
unit tests and diagnostic integration test cover key padding, duplicate,
borrow, boundaries and histories. The tracker returns 0x9e or 0x1a2 and the
wrapper tests 0x1a2 before debit. The byte comparison concerns the separate
native-layout probe. The logical crate does not implement native allocation
or unwinding. No source or gate changes, full CFI match or runtime claim.

## Replay from repository root

```sh
p=research/work-items/RE-011-node115-part-bridge-04-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-bridge-request-mutation/Cargo.toml --target-dir work/b04tests -- --test-threads=1
python3 "$p/verify.py" >work/b04replay && cmp "$p/proof.log" work/b04replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor passed. Base make verify exited 2 after artifact verification at
`verify_packets: Packet file digest mismatch: src/node115-agent-erase-state/nonce.rs`.
Isolated tests passed (tests.log omits duration). The verifier runs
`cargo +1.95.0 rustc -j2 --offline --locked --release --manifest-path research/work-items/RE-011-i3917-bridge-tracker-start/probe/Cargo.toml --target-dir work/bridge04-proof -- -Csave-temps`.
Two replays agreed. Single-bit corruptions of the target duplicate tag,
drop displacement and LSDA landing pad in memory each failed comparison.
The integration reviewer handles the full suite and PR checks.
