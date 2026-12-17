# RE-005 #3929 serialization — GreetingHash at 0x582b520

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base f64e94df55 on f4f914116a. Static comparison of the inline
128-byte field read by the ABCI greeting decoder. Partial, no gate request.

## Observations

The call at ELF VA 0x5821dd9 in 0x5821aa0 reaches the complete FDE
[0x582b520, 0x582bce8). The tag comes from 0x5821150. The tests at
+0x38, +0x40 and +0x45 distinguish 0, 1 and 2. Other u32 values reach
+0x144, writing error byte 5, the found value at result +12 and the name
and range pointers. The 12 bytes at 0x936686 spell GreetingHash and the
16 bytes at 0x456bb0 describe the inclusive range 0..2.

| Wire tag | Decode order | Success storage in decimal byte offsets |
| --- | --- | --- |
| 0 | 32 bytes, 0x58253f0 twice, 0x5434b30 | Two 24-byte vectors at +8 and +32, first hash +56, trailing hash +88 |
| 1 | 0x5ad0aa0, 32 bytes | 96-byte map pair and hash at +0, trailing hash +96 |
| 2 | 0x4e05c10 | Box pointer at +8 |

The first word uses 0x8000000000000001 for tag 0, the map niche for tag 1,
0x8000000000000003 for tag 2 and 0x8000000000000004 on error.
For the two inline reads, +0x128 and +0x200 reject a metered count above
UINT64_MAX minus 32 before storing. A nonoverflowing addition stores the
new count even if over budget. Equality with the budget passes. The
comparisons against 31 at +0x172 and +0x21f require at least 32 bytes.
On short input the error records 32 minus the remainder. The tag 1 error
drops the decoded maps via 0x57e5b20. A failed second vector releases
the first allocation for nonzero capacity at +0x591 with size 72 times
capacity. A failed final hash drops both vectors at +0x716.

## Reproduce

From the repository root on x86_64-unknown-linux-gnu with rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3 and Capstone 5.0.7, run

    d=research/work-items/RE-005-node115-serialization-greeting-hash
    python3 -B "$d/rebuild.py" --controls
    python3 -B -m unittest -v tests/test_serialization_greeting_hash_115.py
    (cd "$d" && sha256sum -c MANIFEST.sha256)

The original generation used --write then --register with the same script.
The script imports the signed-bundle and rpc-response packet helpers, uses
the existing MIT fork and allocator probe, adds metering to the array
reader and compiles greeting.rs and last.rs as object-only Rust. No
Cargo graph, target execution or signing. The rlibs use one CGU with
embedded bitcode. The consumer uses 16 CGUs and ThinLTO, opt-level 3,
overflow checks and v0 symbols. See rebuild.py for all flags.

## Comparison and limits

records.json retains the target instructions, digests, difference offsets,
CIE, CFA, LSDA, object references and destinations. bodies.bin holds
the unlinked compiler output. 1,938/1,992 bytes equal raw and 1,932/1,932
outside 15 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
Every field is checked against its instruction and expected destination.
Only one same-length target FDE matches. The 63 linked CFA bytes and 27
LSDA bytes at 0x3d1434 match, including separate cleanups for the second
vector and trailing hash. The script also checks LSDA alignment padding,
the deallocation GOT slot and the unwind PLT entry. No vtable operand
appears in this body.

Two builds agree. offline.log records one bit flip per target byte,
truncation and unwind controls. Restoring the inline hint on the array
impl yields 2,038 bytes. Changing the reported maximum to 1 produces
identical text but fails the data comparison.

The same build matches 0x5434b30 and its raw-equal callee 0x5821430,
and the vector destructor 0x57e26b0. No helper credit added. Signature,
proof, map and fixed-record types are layout hypotheses. The external
map, record and signature reads are ABI boundaries. Tag, vector and
map cleanup bodies still differ in this build, with sizes in offline.log.
No common linked image or behavioral equivalence follows. See below for
the comparison of 0x2ce1dc0 with three inline record reads.

## Lower decoder at 0x2ce1dc0

The follow-up on 9271a097c1 covers [0x2ce1dc0, 0x2ce2a32) from the
call at 0x2ceaf98 in 0x2ceaf00. lower.rs compiles separately under the
same flags. The second row uses the same range and name bytes at
0x456bb0 and 0x60f7b7. The reader at 0x2cd79c0 supplies the tag.
On tag 0 both calls to 0x232cfe0 receive 0x2e3c0f0 in RDX. On tag 1
the 96-byte result comes from 0x27392f0 and 0x2cabdf0 handles cleanup.
The trailing newtype at 0x2941350, its raw-equal array reader at
0x2cd7ca0 and vector cleanup at 0x2c9cbb0 match in this build.

Tag 2 calls 0x2cd9710 at +0x8d, +0x326 and +0x54b, branching on
each result before reading the next or allocating. On success the
request at +0x85a is for 0x1830 bytes, three 0x810-byte records.
The first 32 bytes per record move separately from the remaining
0x7f0 bytes. Two direct calls through GOT 0x64df508 and two loads of
that slot for six register calls implement the copies. The first three
register calls use r14 and the last three use r15. The allocation and
allocation-error slots 0x64df480 and 0x64df490 resolve via RELATIVE
to 0x6355830 and 0x141e251. This proves the bindings only. Record
field names, tuple versus array spelling and allocator internals remain
unresolved. Returning Ok(triple(d)?) instead of forwarding triple(d)
in the inner reader yields 3,268 bytes, a failed comparison.

The second complete FDE is unique under its own 25 four-byte masks.
3,089/3,186 bytes match raw and 3,086/3,086 outside those masks.
The 33-byte LSDA at 0x278170 and padding match. The two rows together
cover 5,178 bytes with 138 linked CFA bytes and 60 LSDA bytes.
No credit for helper twins. The signature callback, individual record
and map pair in lower.rs are opaque. The helper comparisons in
offline.log distinguish each ABI boundary from a matched body.
Next test the common array reader convention in the block headers
at 0x59d5ea0 and 0x2cdc130. The identity gate remains open.
