# RE-001 #3906 · Who completes the shell wait task at 0x2b34500?

Foundation allocation, vendored-crates dependency. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of one complete function, based on 4e024ea5ff.
No captured binary execution, first-party credit or gate change.

## Evidence

All addresses are ELF VAs. The shell task table at 0x6449b00 points
through a RELATIVE relocation to the 1,331-byte poll at 0x2b1d460.
Its call at 0x2b1d7a8 reaches [0x2b34500,0x2b34894), FDE 0x1181f10.
The matching post-ThinLTO function is Tokio 1.53.1
`task::harness::Harness<T,S>::complete`. The compiled poll references
that function, which in turn references both Stage and Cell drops
specialized for the blocking shell wait closure.

At 0x2b34520 the candidate state is the old word XOR 3. The locked
compare-exchange at 0x2b34527 retries on failure. The successful
iteration tests the old running and complete bits in that order.
The two failure paths identify state.rs lines 188 and 189.
With join interest (bit 3) and a join waker (bit 4), the function
loads a table at task+0x70 and data at +0x78. A null table reaches
the `waker missing` diagnostic at core.rs:584:21. Otherwise it calls
slot +0x10 at 0x2b3459b. The second loop clears bit 4 with another
locked compare-exchange and checks the old complete and waker flags.
When interest has disappeared, the non-null table path calls slot
+0x18 at 0x2b345e3. These slots are consistent with wake by reference
and drop. The concrete runtime waker and the unwind callback at
0x2b3482b remain unknown.

## Reproduce

From the repository root with fresh output paths and cached locked
dependencies. Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7 and GNU binutils 2.42.

```sh
p=research/work-items/RE-001-foundation-shell-complete-2b34500
s=research/work-items/RE-001-foundation-shell-spawn-2b3c9d0
for root in "$PWD"/work/i66/build{A,B}; do
    bash "$s/build.sh" "$root"
    bash "$s/result.sh" "$root"
done
python3 "$p/verify.py" work/i66/build{A,B}/result1
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
objdump -d -Mintel --start-address=0x2b34500 --stop-address=0x2b34894 artifacts/node/115/hl-node
```

The scripts from 64e9c8b0b5 build the locked blocking, occurrences and
time-errors probes offline, then the combined independent Rust shell
model with anyhow::Result<()>, PIC, opt-level 3, overflow checks,
one codegen unit and a ThinLTO driver. Only saved objects are inspected.
The build scripts also generate other partitions that are excluded here.
Use `--write` on verify.py to regenerate the unlinked bodies.bin and
census.json. offline.log records both builds' comparisons.

## Implementation and comparison

One normalized-only match, zero raw-equal bodies. Both builds reproduce
the same 916 bytes and field records. 769 bytes agree raw and 769/769
agree outside 36 four-byte fields plus the checked three-byte
GOTTPOFF initial-exec to local-exec instruction rewrite at +0x4e.
The two TPOFF32 operands encode -0x460 and -0x458. The context
displacement -0x1130 agrees with the shell join release probe.
The remaining offsets are PC32, PLT32 and GOTPCREL. The verifier
checks each destination, GOT binding, six diagnostic byte strings and
six source path suffixes with exact line and column. Path prefixes
differ. The 96 LSDA bytes at 0x264f30 match exactly. The shared unwind
check compares CIE 0x103d604 and the FDE outside personality,
CIE-reference, initial-PC and LSDA-reference fields.

The verifier rejects a low-bit change at every byte, a shifted start,
an extension and a truncation. Redirecting the Stage call to Cell,
swapping in the adjacent assertion location or moving the format by
one byte passes masked equality but fails the destination check.

## Limits and next question

The 194-byte Cell drop matches outside its fields. This object's
Stage drop is 199 bytes against 208 at 0x2aae1b0. The separate
208-byte Stage comparison in the spawn packet does not resolve
this call-target discrepancy. The incoming poll here measures 1,246
against 1,331 bytes with the opaque worker. Neither caller nor
callee earns additional credit. Full TLS layout, dynamic destinations,
transitive helper closure, linked image and runtime behavior remain
open. Next, test how the borrowed shell request affects the poll's
spill across thread-local registration at 0x2b1d611.
