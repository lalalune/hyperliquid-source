# RE-005 #3912 · Compact Mode for kkk and mmm at 0x53a6400

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8601f56194. Which payload do the two compact vote wrappers share?
This complements [pretty Mode](../RE-005-i3912-vote-mode/) and resolves two
of the [registerToken lookalikes](../RE-005-i3912-spot-deploy-json/newtype/).

## Evidence

All addresses are ELF VAs. Decoding from the start of the vote writer
at 0x53affb0 and each intermediate FDE gives the following paths.

| Key | Key LEA | Literal | Transfer | Wrapper | Call to Mode |
|---|---|---|---|---|---|
| mmm | 0x53b012d | 0x924a7f | 0x53b014a | 0x5122670 | 0x512277b |
| kkk | 0x53b250b | 0x924a79 | 0x53b2528 | 0x512f150 | 0x512f25b |

Both call the FDE [0x53a6400, 0x53a6703). The qword at rdi indexes
signed displacements relative to 0x92297c. In index order the four
destinations are body +28, +347, +71 and +114. The first three quote
the one-byte keys e, n and t. The fourth appends an opening brace,
quotes m, writes a colon, then loads the qword at payload +8 at
0x53a64f7. It calls 0x50fc010 at 0x53a6500, compares the output
length with spare capacity and copies digits through 0x64df508
before the closing brace. The reserve path is taken at equality
for single-byte writes and on insufficient room for the digit run.
The switch assumes a valid discriminant. There is no observed invalid
tag rejection here.

## Implementation and comparison

The inferred identity is VoteGlobalAction's Mode, with three unit
variants and an externally tagged u64 newtype. The names and wrappers
come from the independent MIT action serializer in
src/node115-alt-trading-action-serialize/src/vote_global.rs.
[probe.rs](probe.rs) projects the tagged vote and noop arms. It retains
a word-vector reservation so that allocation can be shared. The
vote-only experiment reproduced Mode but specialized reserve to 127
bytes. Including noop restores the 142-byte reserve body. The probe
does not assert the original crate partition.

[build.sh](build.sh) reuses the locked rmp0814 harness and borrowed
Vec writer from [compact operation](../RE-005-compact-operation-50c5a90/).
It adds inline(always) on serde_json 1.0.154 serialize_newtype_variant
in the scratch build. Default inline gives a 765-byte control. The
two clean ThinLTO builds with the additional hint produce identical
771-byte STT_FUNC bodies, relocation records and helper comparisons.
Cargo package hashes in symbol names vary with the scratch directory.
The replay resolves exact names within each build before removing their
hash suffixes from the report.

One relocation-qualified body, zero raw-equal. 705/771 bytes agree
raw and all 695 fixed bytes agree. [census.json](census.json) lists
the differing offsets and all 19 four-byte object fields with addend
-4. Five PC32 references cover the table and four literals. Thirteen
PLT32 calls reach three functions. The GOTPCREL operand resolves to
memcpy. All ten decoded CFI rows agree and both LSDAs are absent.

| Destination | Object and target bytes | Raw equal | Equal outside fields | Calls |
|---|---:|---:|---:|---:|
| 0x50a3510 string escape | 552 | 516 | 512 | 2 |
| 0x50fc010 unsigned decimal | 322 | 295 | 294 | 1 |
| 0x5963a10 reserve | 142 | 132 | 130 | 10 |

The checker follows all 20 helper operands, including the escape and
hex tables, all 100 digit pairs and the itoa overflow location at
line 224 column 1. File prefixes differ. It checks the target's
dynamic slots and symbol roles. It does not close the allocation
and panic callees, linked placement or full location bytes. No vtable
edge was seen. No caller, helper, copy or second use receives credit.

## Reproduce

Run from the root on Linux x86-64 with rustc 1.95.0, Cargo 1.95.0,
Python 3.12, Capstone 5, pyelftools and GNU binutils. Use fresh
directories. Only compiler outputs and the authenticated ELF are read
for comparison. Neither the probe nor the captured programs run.

```bash
p=research/work-items/RE-005-i3912-vote-mode-compact
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/final80f
bash "$p/build.sh" work/final80g
bash "$p/build.sh" work/final80control control
python3 -B "$p/census.py" work/final80{f,g,control} >work/mode80-replay.log
diff -u "$p/offline.log" work/mode80-replay.log
objdump -d --start-address=0x53a6400 --stop-address=0x53a6703 artifacts/node/115/hl-node
```

Initial capture used --record then --register through upsert_windows.
[offline.log](offline.log) includes both length controls and a changed
bit at each of the 771 byte positions, including all placed operands.
No gate changes. Next check whether the compact YY wrapper also
inlines its full optional vote payload.
