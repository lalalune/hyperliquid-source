# RE-008 / #3926 · Which queues does each consensus server construct?

Linux x86-64 node #115, ELF virtual addresses in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 6d85e15041. Partial static result for consensus, including
Tokio and core helpers. **Ten full extent matches in length, ten byte
mismatches** across 4,192 bytes. Zero raw or relocation-qualified matches.
No registration, component attribution change or gate request.

## Observations

Both server FDEs at 0x2af0660 and 0x2cbbbe0 reference a Rust Location
for node/src/consensus/server.rs line 217 column 45. Each calls the same
seven distinct FDEs below with a pointer and length for the indicated
label. Each server has its own copies of those strings. The checker decodes
both callers, checks the argument loads, and verifies the 14 incoming edges.
A separate .text scan for direct E8 calls with a linear decode from the
containing FDE start finds two more calls to 0x2cee660. Calls at 0x2af5417
and 0x2cc1890 pass the 25-byte label `nv stream execution state` at
0x60625e and 0x60f48a respectively. The common 176-byte constructor
therefore serves two names. The same scan finds one incoming call for each
of the three disposal loops below. Indirect calls, code outside FDEs and
nonlinear instruction streams are outside that count.

The 514-byte FDEs each allocate a block, a 512-byte object aligned to 128
and a 24-byte object aligned to 8. Both returned handles carry the same two
pointers and the input string. Only the first handle has the word 5000
at +32. Its purpose is unresolved.

| Start | Exclusive end | Label | Block bytes | Inferred element bytes | ArcInner cleanup |
|---|---|---|---:|---:|---|
| 0x2cee240 | 0x2cee442 | external tx | 800 | 24 | 0x2c8dca0 |
| 0x2cee450 | 0x2cee652 | override fraction | 288 | 8 | 0x2c8ae20 |
| 0x2cee660 | 0x2cee862 | execution state | 5664 | 176 | 0x2c90380 |
| 0x2cee870 | 0x2ceea72 | in msg | 2080 | 64 | 0x2c8e400 |
| 0x2ceea80 | 0x2ceec82 | abci digest | 1312 | 40 | 0x2c8f050 |
| 0x2ceec90 | 0x2ceee92 | out msg | 12064 | 376 | 0x2c8e830 |
| 0x2ceeea0 | 0x2cef0a2 | l1 hash | 1312 | 40 | 0x2c8f050 |

The [two-build log](offline.log) gives symbol names, full hashes, field
offsets, endpoints, CFI, exception tables and every differing byte position.
The [model](meter.rs) uses Tokio 1.53.1 unbounded MPSC, with 32 slots
and 32 bytes of block metadata, plus an Arc counter. It uses batch 17
stand-ins. For example, the probe type PeerView models the width of
execution state only. The two 40-byte cases even have the same object
hash and target ArcInner cleanup, but distinct receiver and sender drops.
The verifier rejects both swaps of these cleanup pairs.

## Why the constructors miss

For each STT_FUNC the checker places 13 four-byte RELA fields with
addend −4. Type 9 references use GOT slots and type 4 uses direct
destinations. The checker verifies the RELATIVE bindings, memcpy dynamic
symbol and unwind PLT entry. After placement, all bytes before +0x18e
agree except five conditional branch displacements. The bytes from +0x1c2
through the end agree. In between, all three error calls still pass
the expected alignment and size to the same slot.

| Path | Object offset | Target offset |
|---|---|---|
| Block allocation failure | +0x18e | +0x1b2 |
| Channel allocation failure | +0x19e | +0x18e |
| Counter allocation failure | +0x1b0 | +0x1a0 |
| Reference overflow trap | +0x1c0 | +0x1b0 |

Only the diagnostic prefix comparison sets aside those five branch
displacements. It separately checks their destinations and rejects
one-bit mutations at all 35 sites. The cold blocks are compared in place
by arguments, branch and callee. No code is reordered. The exception
tables differ too. The object has six call-site entries and the target
has seven, including the no-landing-pad range starting at +0x1b0.
Two codegen units for meter also changed the stack initialization order.
One unit removes that difference.

## Three disposal loops

The [earlier niche probe](../RE-002-node115-tokio-niche-release-link/README.md)
reported two-byte misses. The [new probe](drain.rs) uses a transparent
wrapper that actually releases its field. Each pop and payload-drop
destination is predicted from another FDE at operand offsets +250 and +280.
The other three fields bind sized deallocation, unwind and cleanup panic.
After placing all five, only the low byte of the movabs immediate and the
conditional jump opcode differ. The checker verifies the cmp operands
and exit target, then derives the exact exit set from each pair.

Let H = 2^63. Intervals below use unsigned bit patterns. The first
row uses a signed comparison and the others use unsigned comparisons.

| FDE | Independent caller | Object → target | Exit interval |
|---|---|---|---|
| 0x2c90380..0x2c90447 | 0x2cd9850 | jl H+2 → jle H+1 | [H,H+2) |
| 0x2c8e400..0x2c8e4c4 | 0x2cda410 | ja H+3 → jae H+4 | [H+4,2^64) |
| 0x2c8e830..0x2c8e8f7 | 0x2cd9d00 | ja H+7 → jae H+8 | [H+8,2^64) |

Changing just the immediate or just the opcode changes the interval in all
six trials. All three 32-byte LSDAs agree exactly. Across all ten FDEs,
the comparison checks the range and CFI instructions ignoring trailing zero
padding, and CIE bytes outside the personality reference. Personality
identity, complete helper bodies, concrete types, indirect wake/drop
vtable entries and whole-ELF placement remain unresolved.

## Reproduce

From the repository root on Linux x86-64 with rustc and Cargo 1.95.0,
Python 3.12, pyelftools 0.33 and Capstone 5.0.7. [Build commands](build.sh)
use the locked Links dependencies offline, ThinLTO, opt-level 3 and
overflow checks. Two object builds share the dependency cache under work/.
The comparator imports frame parsing from the server-links packet.
No target, probe or network service runs.

```sh
d=research/work-items/RE-008-node115-server-queues
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/queues-replay.log
cmp "$d/offline.log" work/queues-replay.log
```

Can a separate upstream Block::new instantiation preserve
the stack initialization order while placing its failure after the trap?
