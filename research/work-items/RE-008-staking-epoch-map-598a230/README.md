# RE-008 #3928 · Epoch map visitors at 0x598a230 and 0x59b9df0

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. Source reference ea9be65410.

## Question

Which compiled readers service the staking epoch history when the input
supplies either a map or a sequence of pairs? Can both be recovered from
the same instantiation with the correct row cleanup?

## Observations

In the [epoch harness](../RE-008-alt-epoch-records/) the EpochTracker
at 0x4a844c0 calls EpochValues at 0x49a92c0 through the fields at
+0x23c and +0x604. The latter's +0x209 calls 0x4b876e0. The verifier
follows all three direct calls in the original build and checks the
compiled callee symbols, lengths, bytes outside relocation fields and
operands. The second build configuration preserves this last 2,073-byte
reader. Its three direct calls lead to these complete .eh_frame FDEs.

| Caller field | Reader | Half-open range | Raw | Outside fields | Fields |
|---|---|---|---:|---:|---:|
| +0x136 | map | 0x598a230..0x598a5ce | 859/926 | 850/850 | 19 |
| +0x1e4 | sequence | 0x59b9df0..0x59ba157 | 809/871 | 799/799 | 18 |
| +0x4f9 | byte iterator, prior window | 0x59b5dd0..0x59b615f | 846/911 | 835/835 | 19 |

Only the first two rows are new, both shared foundation L1Map code.
No repeat credit for the byte iterator, callers, helpers or staking.
Each new reader references the duplicate key diagnostic at 0x9385ec.
The map decodes the key and value separately at 0x47a1da0 and 0x4a39620.
The sequence uses 0x4ae2b30 for the pair. All three helper bodies agree
outside their compiler fields. Both paths also match the growth helper
at 0x43bbe20, error at 0x4891b10 and the tree and vector cleanups at
0x5242510 and 0x594d180. For the last, only the 352-byte definition
fits, an 86-byte local copy fails.

## Inference and limits

The build uses L1Map<Round, BTreeSet<CSigner>> from the jailed signer
history. The types are layout candidates. Several 20-byte key wrappers
give the same EpochValues body. The comparisons establish the call
path and row layout without uniquely identifying the original keys.

The original MIT sources remain unchanged. The test build keeps tree
iterator consumers and uses [the separate preallocation module](../RE-005-i3912-l1map-rmp-visitors/)
in a scratch copy. The final crate uses ThinLTO import limit 60 selected
by comparison. It is not a recovered build parameter. With allocation
in the visitor, both lengths still agree but the zero-hint branch stores
immediate zero where #115 stores R12 or RBX. The first differing stores
are at +0x136 and +0xff. The normal and control builds retain the same
1 MiB bound. [offline.log](offline.log) includes the instruction bytes.

[bodies.bin](bodies.bin) contains unmodified compiler STT_FUNC bytes.
[census.json](census.json) masks exactly four bytes per PC32, PLT32
or GOTPCREL relocation. [records.json](records.json) includes resolved
addresses and slots, helper comparison hashes, CFI and LSDA bytes.
The two builds agree, including 64 LSDA bytes per new reader. A shift,
truncation or opcode mutation fails independently for each reader.
No placements are claimed. Both paths call the 706-byte constructor
0x4db3a90 and 938-byte dying_next 0x51dc470. The corresponding bodies
here have 691 and 671 bytes. External allocator, unwind and panic
destinations, deeper helpers, remaining data and whole ELF identity
are open. No gate change.

## Replay

Linux x86-64, rustc 1.95.0 (59807616e), release ThinLTO, checked
overflow, Python 3.12, pyelftools 0.33 and Capstone 5.0.7. Run at the
repository root with cached locked crates and fresh output directories.
No captured binaries or compiled harness executables are run.

~~~sh
p=research/work-items/RE-008-staking-epoch-map-598a230
bash "$p/base.sh" work/em-base
bash "$p/build.sh" work/em-a
bash "$p/build.sh" work/em-b
bash "$p/build.sh" work/em-control control
python3 -B "$p/verify.py" work/em-a work/em-b work/em-control work/em-base >work/em.log
cmp "$p/offline.log" work/em.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
c=research/work-items/RE-008-alt-state-decoders/census.py
for d in work/em-a work/em-b; do python3 -B "$c" --packet "$p" --verify --rebuild "$d/release/deps"; done
python3 -B -m unittest tests.test_l1map_rmp_visitors_115 tests.test_alt_state_decoders_115
objdump -d -Mintel --start-address=0x598a230 --stop-address=0x598a5ce artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x59b9df0 --stop-address=0x59ba157 artifacts/node/115/hl-node
~~~

To regenerate, append --write to verify.py, then run
`python3 -B "$c" --packet "$p" --register` and `make catalogue`.
