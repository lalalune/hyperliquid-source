# RE-002 #3929 · hyper-tls-fork caller boundary

Linux AMD64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. All addresses are ELF VAs.
Which native callers actually select the two futures associated with
`z_forks/hyper-tls-fork/src/client.rs`, and how far does the public rebuild match?

## Observations

The vendor inventory's sole client.rs and build provenance's directory
offset resolve to the 36-byte path at file offset and VA 0x43ab2d.
Following R_X86_64_RELATIVE pointers to Rust Location records, RIP-relative
LEAs and poll slots at table +24 gives these pairings. The columns show
hex addresses. Each caller returns either table in RDX with R14 copied to RAX.

| Caller / FDE bytes | Error object table | Error future → poll | Normal future → poll |
|---|---|---|---|
| 15d0660 / 882 | 6400fc0 | 6401018 → 15e92e0 | 6400f80 → 15d09e0 |
| 16d7df0 / 1223 | 640a660 | 640a6b8 → 16e4b40 | 640a620 → 16d82c0 |
| 294f1a0 / 882 | 6440da8 | 6440e00 → 2a35030 | 6440d68 → 294f520 |

The three bodies compare four bytes with 0x70747468 and byte five with
0x73. Equality bypasses the flag check. On mismatch a nonzero byte at
RDI+0x18 (saved in R14) selects the error path. The missing scheme path
checks the same byte. Each builds a 24-byte record with a pointer value
of 1, the error object table and a zero state byte at +16. Each table's
+32 slot resolves to 0x2e9a640, whose 36-byte slice at 0x6247ac reads
“https required but URI was not https”. This binds the prior small-FDE
Display comparison's PC32 field at +14 to actual data. The final indirect
formatter dispatch remains open.

The 24/8 size/alignment tables lead to three 56-byte polls. State zero
writes 3, copies the two words to output +8 and sets state 1. The other
branches reference client.rs:142:30 and dispatch through GOT 0x64e1368
and 0x64e1360. Their respective stubs load the completion and panicking
messages and share endpoint 0x1680e80. This checks the three masked
disp32 fields per prior zforks ThinLTO poll (+35 PC32, +46/+52 GOTPCREL).
Redirecting each completion call to the other valid slot in memory passes
the old byte mask but fails the message check. The 296/8 tables lead to
two client.rs:127:19 references per normal poll.

The same-extent census hft2 rebuild at 0x16d82c0 remains **unqualified**.
Of 2,065 bytes, 189 differ raw. Excluding only the 212 bytes described by
that record's relocations leaves five mismatches. See offline.log for both
encodings. Three high-bit constants end in 07 upstream and 06 here. The
adjacent LEA at 0x16d84ff compensates (both yield 2^63+4). The ADD at
0x16d877d also changes by one. No further constant masking is justified.

## Source identity and limits

The zf1/zf2 Cargo locks pin public hyper-tls 0.5.0 with hyper 0.14.16,
native-tls 0.2.14, tokio-native-tls 0.3.1 and Tokio 1.44.2/1.45.1
respectively. These are comparison inputs. Public archive VCS metadata
reports 89b5768f2a7167854cb44a9f3ae9c34c43639220. Its call guard at
121–126 and futures at 135 and 150 support interpreting the byte as
force_https and the two locations as async blocks shifted by eight lines.
The prior private-forks patch analysis's dependency repointing hypothesis
cannot be established by that shift. The native branches strengthen
attribution to HttpsConnector::call. They leave the private revision,
specific HTTP implementation, features and cause of the constant changes
unknown. No inference about whether a live client sets the flag.

The independent probe uses a surrogate four-variant output to test
uniqueness. Its poll equals the prior unlinked source bytes exactly despite
having no hyper dependency. Its Display is 21 bytes versus 25 in the ELF.
Neither is a full type reconstruction. The verifier replays archived public
objects from the zforks ThinLTO, harness-small-fde and harness-same-extent
packets, compiling only the independent probe. No new registerable bytes.
Next compare the returned stream layout across the normal polls and their
inner callees. Drop targets are logged only. CFG traversal covers local
direct branches with calls assumed to return, excluding unwind edges and
indirect dispatch. FDE ranges are checked against .eh_frame. No whole
caller equivalence or gate change.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
rustc +1.95.0 --edition 2021 -O --crate-type lib --emit=obj. Base make doctor
and make verify passed. Run from repository root with the #115 FDE index.

Runtime logs: offline.log contains the static comparisons and controls.
No captured code ran.

Proof of change: replay the caller pairings, message targets and five
residual differences with these commands.

```sh
p=research/work-items/RE-002-node115-dep-forks-hyper-tls-fork-proof
python3 "$p/verify.py" >work/hyper-tls-115.log
cmp "$p/offline.log" work/hyper-tls-115.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Optional public source inspection used separately from offline replay.

```sh
mkdir -p work/tls
curl -fsSL --max-time 10 https://static.crates.io/crates/hyper-tls/hyper-tls-0.5.0.crate -o work/tls/h.crate
echo 'd6183ddfa99b85da61a140bea0efc93fdf56ceaa041b37d553518030827f9905  work/tls/h.crate' | sha256sum -c -
tar xOf work/tls/h.crate hyper-tls-0.5.0/.cargo_vcs_info.json
tar xOf work/tls/h.crate hyper-tls-0.5.0/src/client.rs | cat -n | sed -n '121,151p'
```
