# RE-005 #3912 · GasAuctionChange in the pretty VoteGlobalAction F tuple

Action-wire, vendored-crates dependency. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 175a179eb2. Can the complete tuple serializer at 0x4675050
be rebuilt with the four buffered fields and both cleanup paths?

## Observations

ELF virtual addresses. FDE 0x12b5598 covers [0x4675050, 0x46755a0).
Scanning .text for E8/E9 rel32 candidates finds only 0x46be53e.
The [word study](../RE-005-i3912-vote-buffered-words/) checks the F
literal in 0x46bd4e0, tuple setup and first element at 0x46be52d.
The second element reaches this writer. Indirect callers remain unknown.

* At 0x4675064 the first qword selects D on 2. That path builds tag
  18, index zero. The other path allocates 320 bytes for four 80-byte
  entries and names the struct GasAuctionChangeParams.
* At 0x467516c and 0x46752f2, d and i pass words at +16 and +24
  to 0x466fd10 (zero test). At 0x4675234, s passes the initial word
  and +8 to 0x4670310 (comparison with one). Result tag 28 exits
  through 0x46752fe, dropping already buffered entries. A full vector
  grows through 0x64e5f98. The m word at +32 goes to 0x45a7a30.
* On success tag 26 and five words are stored on the stack and again
  into the 64-byte allocation. E uses tag 20 and index one. Both arms
  append a 64-byte value to the outer vector, growing via 0x64e5f90
  on equal length and capacity. At 0x4675585 the cleanup passes the
  whole pending value at rsp+248 to 0x46ecd10.

## Reconstruction and controls

[driver.rs](driver.rs) adapts the independent
[MessagePack model](../RE-005-i3912-vote-tier-rmp/) to pretty JSON.
The D/E interpretation and optional wrapped word types agree with the
literal and helper checks. The extra tuple callers and the partial vote
enum are compiler probes. No decoder validation or private types inferred.
The harness uses the existing locked dependencies, scratch serde 1.0.229
and a crate-scoped mutable aliasing option. The serde inline choices
and [boxed.rs](boxed.rs) are code generation hypotheses. The guard
keeps the pending Content intact if allocation unwinds. Successful
transfer separates the Vec parts and reunites them in the same order.
All unsafe operations are confined to this static build probe.

Two independent builds agree on the object and comparison records.
1,210 of 1,360 object bytes agree raw. Object and linked text match
on all 1,204 bytes outside 39 four-byte PC32, PLT32 or GOTPCREL fields
with addend −4. [census.json](census.json) retains every operand,
both unwind records and the negative build. CIE and FDE comparison
excludes the personality pointer, CIE distance, PC and LSDA address.
The personality is checked separately. All 125 LSDA bytes at 0x344c44
match including the filter. Every single-byte bit flip was checked.
Masked mutations change the resolved address. Short, long and ordinary
Box builds are rejected. The last emits 1,393 bytes, reloading the
payload after allocation. No captured or rebuilt executable ran.

Both Option helpers, allocation error handlers, cleanup panic and
personality agree outside relocations. The m writer spans 381 versus
285 bytes. Growth spans 94 versus 100, allocation 178 versus 194,
sized free 152 versus 165 and field vector drop 176 versus 192.
The rebuild shares one 1,101-byte Content drop for two distinct
1,005-byte target functions. No helper credit. Nested operands,
link placement and component identity remain open. Next try retaining
the m field writer from the word study in this same build.

## Reproduce

From repository root, Linux x86-64, rustc and cargo 1.95.0, Python 3
with pyelftools and GNU binutils. Use two fresh output paths and the
offline lock. The recorded run reused independent dependency caches
work/l89/i/deps and work/l89/j/deps via CARGO_TARGET_DIR.

```sh
d=research/work-items/RE-005-i3912-pretty-gas-change
unset CARGO_TARGET_DIR
bash "$d/build.sh" work/l90/gas-i
bash "$d/build.sh" work/l90/gas-j
python3 -B "$d/census.py" --builds work/l90/gas-i work/l90/gas-j
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial recording adds --write to the two-build check, then runs
`python3 -B "$d/register.py"` and `make catalogue` after staging.
No gate change.
