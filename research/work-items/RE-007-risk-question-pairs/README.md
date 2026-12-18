# RE-007 #3916 · Which pair lists encode Question, sotq and sqts?

Risk dependency research. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3990ac24b7. Three rmp-serde instances, no first-party or gate credit.

## Evidence

The complete ELF VA FDE [0x415e620,0x415edc5) reads a 120-byte row,
loads the key at +112 at 0x415e75a and passes the row base to Question
at 0x415e8ae (direct to 0x3c0bfe0) or 0x415ea37 (buffered to 0x3c0c360).
Both destinations were localized in RE-007-node115-risk-question-rmp.
Both rebuilds also reproduce these two 507- and 843-byte callees outside
their own relocation fields. The incoming caller remains unknown.

The 552-byte parent at 0x3d33340 references the four bytes sotq at
0x45a140 via 0x3d33426. It takes the field at +72 at 0x3d33444 and
calls 0x412d100 at 0x3d33450. This is the second field in the same
settled history writer that selects sots in RE-007-risk-outcome-pairs.
The complete FDE [0x412d100,0x412d830) steps 24 bytes at 0x412d223
and loads two qwords at +8 and +16 at 0x412d230 and 0x412d234.
The first goes through the tuple element helper, the second through
write_uint at 0x412d391 (direct to 0x3d517e0) or 0x412d4f4 (buffered
to 0x3d51450). The key and value encodings agree with the JSON sotq
row layout in RE-007-node115-risk-question-entry.

The third field sqts is referenced at 0x3d33467 (0x459f00), with
+144 selected at 0x3d33485 and a call at 0x3d33494 to the complete
FDE [0x413e790,0x413ec6b). It reads 96-byte rows with a key at +88.
The direct path calls 0x3c03730 at 0x413e933. The buffered path
calls 0x3c03900 at 0x413e9cf. Both four-field N/D/u/o writers also
match in this build outside their own relocation masks (449 and 781
bytes). QuestionSpec is a model name. The buffered path compares
[rsp+0x54] against 2 at 0x413e8b0. Both branches ultimately emit
the same 0x92 pair header but keep separate reserve calls to
0x43bd910 at 0x413e8de and 0x413eb34.

## Implementation and comparison

The borrowed pair iterator in probe.rs uses the layout model from
RE-007-risk-outcome-pairs with the Question records and locked dependencies
from RE-007-risk-set-rmp. The u64 keys, newtype choices and the
meaning of each skipped word are inferences. Two plain u64s yielded
1293 bytes for sotq. A Cell<u64> value in an exploratory build with
the outcome-pairs manifest yielded 1885 bytes. A distinct derived
newtype value retains a separate key helper and reproduces both paths.
This does not uniquely identify the Rust types.

With a plain u64 key shared by all three iterators, the QuestionSpec
sequence measured 1957 bytes with out-of-line key writers. Compiling
that sequence separately with a plain key gave 1179 bytes, merging
the buffered reserve paths. A distinct derived u64 newtype for the
sqts key lets the compiler inline its tuple writes separately. Both
reserve calls now remain. The other two sequences still share the
out-of-line key writers. No inlining flags or vendor edits were used.

| Complete FDE start | Raw equal | Equal outside RELA | Fields |
|---|---:|---:|---:|
| 0x415e620 | 1860/1957 | 1853/1853 | 26 |
| 0x412d100 | 1742/1840 | 1736/1736 | 26 |
| 0x413e790 | 1172/1243 | 1167/1167 | 19 |

Two clean builds reproduce the same three distinct bodies and bindings.
Together 4774/5040 bytes equal raw, 4756/4756 outside RELA. No
function is fully raw equal. records.json lists each four-byte PC32,
PLT32 or GOTPCREL field, symbol, addend -4 and destination. bodies.bin
stores unlinked compiler output only. check.py compares all equal-length
CFI rows in each matching unit, verifies the dynamic bindings and rejects
5040 one-bit changes and three shifted windows. Swapping the nested
Question and QuestionSpec callee pairs passes the mask-only test and
fails the destination check in each direction. Rust tests cover empty
sequences, 127/128, maximum key and value, ForceAll, stride and offsets.
Only reconstructed Rust ran.

## Limits

The two 316-byte key writers each differ at ten unmasked positions.
0x3d517e0, 0x3d51450 and 0x41d4150 measure 1966/626, 926/901 and
346/324 bytes built/target. Helper relocations, LSDA, vtables, linked
data and whole-risk identity remain open. Next trace the incoming
caller of 0x415e620 and reconcile the buffered tuple end helper.

## Reproduce

Use fresh work directories from the repository root with Python 3,
GNU readelf and the checked-in dependency paths. Add --write to the
first check to regenerate records and object bytes.

```sh
p=research/work-items/RE-007-risk-question-pairs
mkdir -p work/qh9j/src
cp src/node115-risk-set-rmp/Cargo.toml src/node115-risk-set-rmp/Cargo.lock work/qh9j/
cp "$p/probe.rs" work/qh9j/src/main.rs
for i in a b; do
  cargo +1.95.0 rustc --manifest-path work/qh9j/Cargo.toml --target-dir work/q9jnew-$i --release --offline --locked -j4 --bin risk_set_rmp -- -C save-temps
  python3 "$p/check.py" work/q9jnew-$i
done
cargo +1.95.0 test --manifest-path work/qh9j/Cargo.toml --target-dir work/q9jnew-a --release --offline --locked -j4
python3 "$p/register.py"
make catalogue
make verify catalogue-check
```

## Outside placement of the seven sequence writers

Additional test on base 6190e92a5d. Run after the two builds above and
those in RE-007-risk-set-rmp and RE-007-risk-outcome-pairs. The script
reads the source symbols and hashes from the records. It extracts code
and relocations from the actual Rust objects and ignores the resolved
operands in those records.

```sh
p=research/work-items/RE-007-risk-question-pairs
for i in a b; do
  python3 -B "$p/place.py" work/rmp-$i work/p8-$i work/q9jnew-$i >work/placed-$i.log
  diff "$p/placement.log" work/placed-$i.log
done
```

The two outside 2,120-byte map writers at 0x4160910 and 0x4172540
have 27 call and RIP-relative fields in the same order. Only the
iterator and two value callees vary. The slice of pairs needs no
iterator call, leaving 26 fields. For sotq the value writer is the
same object symbol as the integer key writer for each output type.
The shorter sqts object has 19 fields, with a reserve call in the
key path and fewer out-of-line calls. The ordered role selection in
place.py is a hypothesis based on those compiled call sites.

For 0x4151ca0 and 0x4138f30 the two 589-byte direct set witnesses at
0x4133340 and 0x41614a0 agree on all 12 fields. Use the owned-buffer
array, integer and end calls from 0x4130260 for the corresponding
writer roles. The latter FDE also supplies a check on the six cleanup
and error operands. All five disassemblies and the exact operand
destinations are summarized by digest and field order in placement.log.

For each of the eight record calls, search the lane's FDE starts
[0x3bf6950,0x6400000) excluding the seven measured starts. Compare
the compiled child using its own size and RELA mask. Requiring
uniqueness failed for six of eight, first at OutcomeSpec (942 bytes).
Choose the uniquely nearest match to the caller by VA distance.
The six alternatives in the 0x4d7 region each fail when substituted.

The seven complete functions (six distinct unlinked bodies) agree
on all 10,170 bytes after 147 predicted placements. Shifting each
operand by eight and replacing each of the five direct pair value
calls with its buffered variant also fail. This result depends on
outside #115 call patterns and placement locality. It does not
establish historical linker settings or reproduce every callee.
Registration retains the unplaced comparisons with their original
relocations. No additional window or gate is claimed.
