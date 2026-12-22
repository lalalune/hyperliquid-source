# RE-002 #11388 | Byte-vector guard under default MIR optimization

Does the 293-byte default-MIR rebuild reproduce the fork's payload check and
decoder effects despite the 295-byte target extent? Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed main through `45bdeafe4ff102700e1fd6186ba8396f6b380345`.

The supplied lalalune #11388 scope remains valid. Its bincode deque item
is already satisfied by research/byte-windows/serialization-a-deque-size.json
(536 bytes at 0x24e8860 with five relocation fields). The eight distinct
source crates and integrated build remain incomplete. No hosting API queried.
The seed catalogue is empty. Serialization is at 3/4 gates on this baseline.

## Evidence

Change types: non-ui

Test results: From repository root with the offline Cargo cache and FDE index

```sh
p=research/work-items/RE-002-node115-i11388-a
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rust 1.95.0 (59807616e), cargo 1.95.0 (f2d3ce0bd), Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32, GNU readelf 2.42. The script stages the
MIT RE-005-node115-serialization-vec-u8-decode-232bd60 harness in work/,
replaces its fixed eight-byte stub with length.rs and builds the app with
release ThinLTO, 16 CGUs, opt-level 3, overflow checks and saved objects.
The local lock uses cached cc 1.12.0 and find-msvc-tools 0.1.16 because
the inherited lock required unavailable cc 1.14.0. No bootstrap or MIR
override. Initial make doctor passed and make verify stopped at the
pre-existing tools/elf_index.py packet digest mismatch. No repair attempted.

Runtime logs: [offline.log](offline.log) records the successful replay,
object hashes, call offsets, path digest and negative controls. Only the
independent Rust tests run. The captured ELF is static input.

Proof of change: The earlier narrowing packet described three placement
hunks. The registered node115-fp-re005-vec-u8-232bd60 uses a special
-Zmir-opt-level=1 comparison. Container emulation previously sampled
decoder behavior. This packet compares the complete default-MIR outer
control flow with a functioning varint reader, including the redundant
zero-length edge, and checks removal of the fork guard against wire cases.

## Observations

The call at 0x2e37294 in [0x2e37230,0x2e37358) reaches FDE
[0x232bd60,0x232be87). Its first call reaches [0x2cd7ac0,0x2cd7ba5).
After length success, carry at 0x232bd99 exits before storing the sum.
An ordinary charge stores at 0x232bd9f before comparing the limit.
Both budget errors select tag 2. At 0x232bdd5 the unsigned comparison
against reader +24 selects tag 1 for insufficient bytes before calloc.
The later check after calloc can select tag 0 and free the buffer.
The Rust tests distinguish the pre-allocation error from a short read,
including the retained charge and unconsumed payload. They also cover
nonminimal lengths, prefix truncation, limit precedence and addition overflow.

compare.py follows both outcomes of each conditional branch in order,
following unconditional jumps to their destinations and retaining exact
ordinary instruction bytes. It compares calls by role using five compiler
relocations and the target direct destination or GOT slots checked against
readelf. Allocation error is treated as nonreturning. All 92 target and
89 Rust instructions are accounted for. The 15 structural paths include
infeasible combinations of earlier conditions.

The single local reduction is at 0x232be4a. TEST R14,R14 followed by JNS
and JE reaches this block only for length zero. MOV R12D,1 preserves flags.
MOV RAX,R14 and SUB RAX,RBP cannot take JA for zero minus any unsigned
remaining count. For zero remaining ZF is set, otherwise CF is set.
The next four moves use neither RAX nor flags before memcpy clobbers
caller-saved state under the assumed ABI. The checker verifies that sequence
and predecessor chain. Inverting JA, changing the early guard condition,
changing tag 1 or redirecting calloc fails validation. A separate Rust
mutant without the guard fails the short-payload assertion.

## Inference and limits

The observed distinction supports InvalidBytesLength before allocation
for this slice specialization. The private source spelling and reason for
the extra lib.rs line remain unknown. Helper semantics and names use the
prior RE-005 comparisons and ordinary Rust ABI assumptions. This checks
normal paths through the outer body conditional on the same call contracts.
It does not establish helper identity, unwind behavior, allocator internals,
the actual compiler flags or full program equivalence. The test build uses
the same Rust sources separately from the measured release object.
No registerable window, new byte credit, source tree or gate change.
