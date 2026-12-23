# RE-011 #3918 | HyperEvm sequence visitor at 0x2fc0e20

Component evm, Linux x86-64 node #115. Static work from c1313ffac9 with
the EVM lane's prior packets. SHA-256 of artifacts/node/115/hl-node is
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
One selected first-party function. No gate change.

## Evidence

The call at ELF VA 0x33b8bf1 in [0x33b8530,0x33bc7a7) reaches
[0x2fc0e20,0x2fc1cfc). The FDE at 0x11c3dac describes 3,804 bytes.
All 682 instructions decode. The three invalid-length branches share the
32-byte string "struct HyperEvm with 15 elements" at 0x457c80 via
0x6464500. Their Expected vtable at 0x64624d0 has size 16, alignment 8
and a formatting slot at +24 targeting 0x5c4f180. The four overflow
sites refer to 0x6473f88, serde_core/src/de/value.rs line 1096 column 17.
The compiled symbol specializes Serde SeqDeserializer over copied u8
items with rmp_serde errors. The byte sequence is one path of the
enclosing reader. The map path has separate code.

The state read at 0x2fc0ec9 precedes the block read at 0x2fc0f6e.
Calls at 0x2fc106a and 0x2fc120f read block contexts. On missing
elements the loads at 0x2fc1104 and 0x2fc129d both address the 12
bytes 1b60f6000000000000000000 at 0x464984. Both calls through
0x64e1268 resolve to 0x1567990. Compiling the 1971-01-01 midnight
constant with the locked Chrono 0.4.38 gives those bytes. The separately
linked node115_base::time::unix_millis matches all 168 bytes at that
address. The guard periods stored at 0x2fc1152 and 0x2fc12ef are
2,000 and 60,000 ms. The multiply and shift sequences reproduce
unsigned division by these periods. The corresponding initial bucket
numbers are 15,768,000 and 525,600.

The unwind calls at 0x2fc1c6e and 0x2fc1c86 both reach 0x4355cd0
on the partially constructed mempool at rsp+0x1f0. Its ring and tree
cleanup use the same 0x458eff0 and 0x393f740 destinations as the
context destructor. After the second construction fails the first
context also needs destruction at 0x2fc1cc8. The existing context
and block evidence is in RE-011-evm-hyper-drop-3030f20.

## Reconstruction and comparison

The probe reuses that packet's MIT setup and the locked harness from
RE-011-alt-evm-decoders. It inlines the small and big constructors
and links the existing foundation clock across a separate optimization
boundary. In the temporary copy only, a Rust ABI declaration binds the
symbol selected by nm from the base archive. The reference type comes
from the same Chrono rlib, with the same rustc and target. This assumes
that exact ABI and does not establish the original crate graph.

Inlining with a constant quotient gave 3,708 bytes. Using a local
non-inlined clock produced 3,742 bytes and lacked the two mempool
cleanup calls. Separate linking restored them, giving 3,897 bytes.
That build kept the state word live across the read and spilled the
native transfer vector capacity. With the LLVM memory dependence
block search limit set to 50 on the final ThinLTO build, the state
word reload at 0x2fc1539 and the r13 capacity test at 0x2fc1c4b
both match. This is a reproducible compiler choice for this probe.
The node's own LLVM options are unknown.

Both clean builds give the same unmodified post-ThinLTO STT_FUNC
in bodies.bin. One relocation-qualified body, zero raw-equal bodies.
3,561/3,804 bytes agree raw. All 3,532 bytes outside 68 disjoint
four-byte RELA fields agree. census.json contains every raw unequal
offset, field, symbol and target. There are 12 PC32, 38 PLT32 and
18 GOTPCREL fields with addend -4. Each field ends at its decoded
instruction boundary. FDE linkage is checked separately from the
67 CFI and 240 LSDA bytes, which match exactly. The 32-byte CIE
agrees outside its PC32 personality reference to 0x64efa28,
which resolves to 0x5cad7b0.

Twenty-one of 23 distinct direct non-PLT children match outside
their own relocations in this build. In the two 849-byte tree drops
at 0x392d9f0 and 0x3936850, the instructions mov rdi,rbx and
mov eax,0 occur in opposite order at offsets 67 and 500. All
14 differing bytes per body stay unmasked. The verifier records
both candidates. No helper, formatter, epoch or duplicate receives
new credit. The import checks cover memcpy and _Unwind_Resume.
The three calls through r12 follow the memcpy load at 0x2fc1a0e.
Runtime vtable selection at 0x2fc1529, deeper edges, allocator and
panic implementations, final placement and the component denominator
remain open. The inherited block conversion still models an error
layout and leaves transaction hashes unset. The enclosing 0x33b8530
candidate measures 18,013 against 17,015 bytes. Next isolate its
map and sequence branches and the context constructor calls.

## Replay

From the repository root on Linux x86-64 with cached locked crates,
rustc 1.95.0 (59807616e, LLVM 22.1.2), GNU nm, Python 3.12, pyelftools
and Capstone 5. build.sh contains the full release profile and options.
Only the two independent Rust boundary tests execute. They check the
two periods, midnight, one millisecond and a pre-epoch timestamp.
The static comparator rejects truncation, a shifted start, an opcode
flip and each individual mask omission. The initial extraction used
--write on census.py. Registration uses register.py once on an
unregistered tree followed by make catalogue.

    p=research/work-items/RE-011-evm-hyper-seq-2fc0e20
    out=$(mktemp -d work/hyper-seq.XXXXXXXX)
    for pass in a b; do
        bash "$p/build.sh" "$out/$pass"
        python3 -B "$p/census.py" "$out/$pass" >"$out/$pass.log"
        cmp "$p/offline.log" "$out/$pass.log"
    done
    (cd "$p" && sha256sum -c MANIFEST.sha256)
