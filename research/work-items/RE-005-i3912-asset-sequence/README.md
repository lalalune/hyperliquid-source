# RE-005 #3912 · Pretty JSON sequence for NetChildVaultPositions assets

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base dca628f082e42c1f49fd12cb0cea6a59967ffa45. The comparison covers
one serde collect_seq specialization reached from an action-wire payload.
It is charged to vendored-crates under action-wire. No first-party, twin,
other helper or gate credit.

## Reproduce

From the repository root on Linux x86-64 with the locked dependencies cached,
use fresh directories. The script uses the RE-010 rmp0814 harness lock,
repository serde_json 1.0.154 and Rust 1.95.0. No generated ELF or target
is executed. The Rust driver, compiler profile and comparator derive from the
pretty-sets and pretty-evm packets, with ELF readers from tagged-order-arms.

```sh
d=research/work-items/RE-005-i3912-asset-sequence
bash "$d/build.sh" work/seq17xc
bash "$d/build.sh" work/seq17xd
python3 -B "$d/census.py" --builds work/seq17xc work/seq17xd
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add --write to the dual comparison to regenerate census.json and bodies.bin.
The [offline log](offline.log) records the staging paths and two separate
existing dependency caches from pretty-sets. Cargo checked each cache with
--offline --locked, and both the temporary serde_json and driver were built
afresh in each run. Without CARGO_TARGET_DIR the script builds dependencies
under each output directory. For initial registration run
`python3 -B "$d/register.py"` and `make catalogue`.

## Evidence

All addresses are ELF VAs. The caller at 0x46d7e00 references assets,
advances the payload pointer by 24 at +237, calls 0x45f8db0 at 0x46d7f20
and sets the formatter flag immediately. See the caller hash and block
in census.json and the [payload comparison](../RE-005-i3912-pretty-sets/README.md).
The compiled call at 0x66edc is in to_vec_pretty after inlining the payload.
It uses the same key and a 32-byte offset from the enum base including
the eight-byte payload advance. This build tests RAX after the call.
The caller is therefore outside the match.

FDE 0xee95fc spans [0x45f8db0, 0x45f9312). It calls 0x37c7d20 at
+214, +387 and +1209 and the 321-byte digit formatter at 0x46ef430
at +600 and +1143. The iterator decrements a count at +64 from its
argument. A borrowed BTreeSet of u32 is an inference consistent with the
iterator, digit width, field offset and compiled loop. The concrete source
alias and valid asset domain remain unknown.

## Implementation and comparison

The earlier explicit sequence writer gave 1335 bytes. With three codegen
units, checked overflow, ThinLTO and LLVM inline threshold 200, the standard
collect_seq on the borrowed set keeps the iterator step outlined. This
profile passes the inner writer to begin_array and the empty end_array.
Keeping the outer writer in both places gives the same length but moves
the writer load across formatter updates. Thirteen fixed bytes differ
between +112 and +126. Both builds also emit a separate 1071-byte
sequence for the address field. It receives no credit here.

Both object slices and comparison records agree. 1284/1378 bytes agree
raw and all 1282 bytes outside 24 four-byte compiler RELA fields match,
including on the linked ELF. CIE and CFI agree with no LSDA. The verifier
checks target and compiled operands separately, including the two panic
locations, both panic GOT entries and all four indirect memcpy calls via
two loads of its GLOB_DAT slot. It rejects a short extent and flips one
bit at each position, requiring a different resolved address when masked.
No vtable dispatch was identified.

## Results and limitations

The two overflow panic helpers match outside their own relocation fields.
The digit formatter differs at +276/+277. The iterator is 439 versus
471 bytes and reserve is 298 versus 142. No recursive closure is claimed.
The eight-line difference in panic coordinates comes from the temporary
profile's map entry override. External implementations, nested data,
unwind and relocation closure, original source ownership and placement are
open. Next compare the outlined reserve in a build shared with another
element type while preserving both digit calls.
