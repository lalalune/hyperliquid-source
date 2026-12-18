# RE-009 · #11359 · Read the five PT children including packed vector options

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slot 53 at +0x3858 spans 176 bytes. The five children of 0x3d29410
are visited in this order.

1. At +136, the signed overflow branch at 0x451487c distinguishes
   capacity 1<<63 (None) from an ordinary vector. Some carries a
   0x3d67eb0 vector of 80-byte records. A present empty vector still
   has a length child. A nonempty one requires supplied backing bytes.
2. At +160, 0x3d37a50 requires a one-child destination for the qword.
3. At +64, 0x46a2a30 reads dense 64-byte entries as 20-byte keys at
   +40 and four consecutive (qword, unit) values. As in the [agent
   tables](../RE-009-i11359-compact-agent-tracker/README.md), +16 is the
   iteration length and +48 the count child. Disagreement is rejected.
4. At +0, 0x3d39030 visits +32,+40,+48,+0,+56,+16. The three double
   fields are byte-preserving. Both 16-byte options test the dword tag
   and consume the double at +8 when present. The byte at +56 is raw.
5. At +168, 0x43c6a50 yields a (qword, unit) value.

Each record's first 64 bytes reduce through 0x3d1ebc0. Its first pair
visits +24 then +16. Subsequent children use +40, +0 (option), +48,
+32 and +56. The packed options at +64 and +69 test one byte apiece
and each present payload stages a dword at +1 and a **zero qword**
from the stack of 0x15b3fd0. A unit instead contributes an empty
preimage. The reader requires explicit tags 0 or 1 on these typed
inputs. It does not infer an application-specific meaning for them.

The tests compare independent preimages for two populated records,
different option patterns, two table rows, negative zero, None and
Some(empty). They reject missing backing bytes, unsupported tags, bad
lengths and an undersized vector capacity.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-pt
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
