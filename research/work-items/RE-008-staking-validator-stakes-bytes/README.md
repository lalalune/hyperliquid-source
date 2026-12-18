# RE-008 #3928 CValidatorStakes byte visitor at 0x2fd5ee0

Staking, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. Source base 4cc3c674b2 plus the
[EpochState comparison](../RE-008-staking-epoch-bytes/).

## Evidence

Why does this decoder have 124 more bytes than the 0x184f210 visitor?
The reader at 0x33a7340..0x33a9426 calls 0x2fd5ee0 at 0x33a8104.
FDE 0x11c4f88 spans code [0x2fd5ee0,0x2fd619d), followed by int3.
The string descriptor at 0x64647a0 references
`struct CValidatorStakes with 3 elements` at 0x795945.

| Site | Observation | Rust interpretation |
|---|---|---|
| 0x2fd5f17, 0x2fd5f9c | esi = 0 or 1 for 0x2f7fe90 | invalid_length on missing first or second element |
| 0x2fd5f37, 0x2fd5fc5 | calls 0x380b0a0, 0x3600710 | Option and map visit_u8 |
| 0x2fd604d | jumps to 0x2fd607a, zeroes xmm0 and eax | absent trailing set defaults to empty |
| 0x2fd6062 | calls 0x3805570 | present set visit_u8 |
| 0x2fd60c2 | equal goes to tree setup, unequal to capacity test | clean up map after third field error |
| 0x2fd6116..0x2fd6126 | nonzero capacity times 8 times 5, GOT 0x64df4a0 | sized free of ring with 40-byte rows |
| 0x2fd6151 | calls 0x3908d80 until null | consuming tree iterator |
| 0x2fd618a | calls 0x300e520 before resume | exceptional map cleanup |

The [staking decoders](../RE-008-alt-staking-decoders/) and
[577-byte variant](../RE-008-staking-byte-sequences/) inform stakes.rs.
A positional Option still needs an element here. The layout supports a
20-byte validator and two 64-bit stake words. Exact source types, names,
and whether a real byte sequence can reach the later branches remain
unresolved. This comparison concerns generated control flow.

## Reproduce

From the repository root with Linux x86-64, rustc 1.95.0, pyelftools
0.33 and Capstone 5.0.7. Use fresh output directories. build.sh stages the
[locked action reader](../RE-002-node115-elf-rmp-action-readers/) graph,
allocator declarations and first 177 lines of the staking harness.
The resulting types/src/lib.rs SHA-256 is
`df6d252a4e866c1d030047add768d1c0c3942f4872c9fb4315d377386f38e919`.
Offline compilation only, no final link or execution.

~~~sh
p=research/work-items/RE-008-staking-validator-stakes-bytes
bash "$p/build.sh" work/stakes-a
bash "$p/build.sh" work/stakes-b
bash "$p/build.sh" work/stakes-c control
python3 -B "$p/verify.py" work/stakes-a work/stakes-b work/stakes-c >work/stakes.log
cmp "$p/offline.log" work/stakes.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2fd5ee0 --stop-address=0x2fd619d artifacts/node/115/hl-node
~~~

## Comparison and limits

With the same ThinLTO import evolution factor 0.4, omitting rows.rs
gives 577 bytes matching 0x184f210 outside fields. Exposing a consuming
map iterator in the final crate keeps dying_next separate and allows
inlining of the destructor loop. The two clean builds reproduce the longer
visitor. These flags and the retained function pointer demonstrate a
sufficient build context. They do not identify original build settings.

638/701 positions agree raw. All 633 outside six PC32, seven PLT32 and
four GOTPCREL fields agree. Only this FDE matches among 65 of length
701. Placing each four-byte field at the observed destination minus four
minus field VA reproduces all 701 bytes. This checks consistency with
the target layout. verify.py rejects exchanged 114-byte helper targets,
shifted windows, truncation, dropped fields and single low-bit changes.
bodies.bin contains unlinked code. census.json records target and control
bytes and the field map. Regenerate with --write, then run
`python3 -B "$p/register.py"` and `make catalogue`.

63 CFI and 48 LSDA bytes agree, as does the CIE after personality
placement. Expected::fmt and vtable layout at 0x64624d0 agree. The
Location at 0x6473f88 agrees only on file suffix and line 1096 column 17.
Seven helper bodies agree outside their own fields. This build emits
958 bytes for 0x3908d80 against 938. Next test the iterator's allocator
code generation. Recursive placement, external sdallocx, _Unwind_Resume
and whole-component identity remain open. One new relocation-qualified
window, no extra credit for the control or callees, no gate change.
