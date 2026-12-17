# RE-001 #3906 foundation 27 | Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested parent a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277 plus the accompanying source change. Independently authored Rust.
What do the two direct callers do with the projected endpoints?

## Observations

All addresses are original ELF VAs except explicit file offsets. See offline.txt for
the CIE-linked FDE headers, body hashes, caller excerpts, both complete leaf and fold
disassemblies and signed little-endian dispatch data. The index agrees on all four
ranges. The seed catalogue has no inferred entries. Existing projection evidence
identifies the two direct sites. The census already reports 114/114 for 0x152e360
and the ThinLTO external binding reports 364/380 for 0x159a9e0. A scratch Rust
array-reference projection also produced 116 bytes with an early base load and
different branches. No new compiler match or coverage is claimed.

At 0x14f7fbe and 0x14fa66f the respective unsigned differences use offsets
0x30 minus 0x38 from RAX and 0x10 minus 0x18 from RBX. Borrow branches precede
the projection calls at 0x14f7fdc and 0x14fa686. The same stack slots (RSP+0x28
and RSP+0x40 respectively) go directly to 0x159a9e0 at 0x14f7fe6 and 0x14fa692
with ESI cleared. Both callers add R13 to the return and branch on carry.
This order matters when a later record fails before the final addition.

The fold skips equal endpoints, derives counts by unsigned high multiply
by 0xcccccccccccccccd then shift by six (division by 80), and advances by
0x50. R8 points 72 bytes into each record. Each loop indexes signed relative
offsets with the leading qword. The two RIP-relative bases are 0x468594
and 0x4685a4. For the four decoded entries, W means a little-endian u64 at
the given byte offset and B means one byte.

| Index | First destination | Second destination | Contribution |
|---|---|---|---|
|0|0x159aa1e|0x159aacd|W24|
|1|0x159aa70|0x159ab20|unsigned minimum of W24 and W40|
|2|0x159aa30|0x159aae0|B59 minus B58, then saturating adds of W24 and W72|
|3|0x159aa60|0x159ab10|W16|

Byte borrow goes to 0x159ab4f. The two internal additions select all ones
on carry. In contrast the accumulations at 0x159aa7f and 0x159ab2f branch to
0x159ab42 on carry. The second span continues with the existing RSI sum.

## Evidence

Change types: non-ui

Proof of change: Previously lib.rs exposed only project and the adversarial,
target_emulation and target_vectors tests checked endpoints. The same no_std
crate (core only, no Cargo dependencies) now composes project with a bounded
record fold and caller arithmetic. tests/projected_total.rs checks ordering,
empty storage and domain guards. The verifier decodes four FDEs, checks direct
branch boundaries in the two helper bodies and the two pairs of caller xrefs,
then uses actual table destinations with manually interpreted arm semantics,
wide Python arithmetic and circular indexing independently of Rust's span slicing.
Swapping the first two relative offsets in a copy of the second table retains
valid destinations and causes 104 mismatches. Unmodified data gives 3840/3840.

Test results: From repository root on Boat Linux AMD64 run the following.
Both make checks passed. Six Rust tests passed. Python runs only the newly
compiled local Rust harness. Tool versions and inputs are in the logs.

```sh
p=research/work-items/RE-001-node115-part-foundation-27-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-two-span-projection/Cargo.toml --target-dir work/f27/build
python3 "$p/verify.py" >work/f27/replay.txt
diff -u "$p/offline.txt" work/f27/replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.txt and tests.txt. No captured execution or byte masks.

## Inference and limits

The ring interpretation assumes normalized head and count at most capacity.
The safe adapter uses zero-based byte offsets and valid storage. InvalidRange
and UnknownTag are local guards. No target bounds check for the dispatch index
is implied. Error names model branch exits only. Original types, reachability,
indirect error handlers, other callers and whole-caller identity remain open.
Next trace the producers of the four tags. No gate or registry changes.
