# RE-006 #3915 per-maker result and fill-side construction

- Component `orderbook`, Linux x86-64 node #115
- SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source base `7f21f18d2f99514a8d8d5c84635931ecb883bada`
- Status is a partial independent Rust reconstruction with an offline differential check. No gate or byte-window credit requested.

This packet follows both calls from each maker into its side constructor, including the priority branch, owned builder copies, the full fill presented to the margin helper and the two forms of rejection. The earlier RE-010 perpetual match-size, perpetual fill-margin and resting-priority packets provided leads for offsets and test inputs. The current comparison rechecks the four complete target frames and keeps their callees separate. At `origin/main` snapshot `b81daafc3000f85a98675e8d75a49544025a5f03` none of these four intervals overlapped the 131,284 registered node windows. The adjacent drop helpers already have independent coverage.

## Reproduce

Run from the repository root on x86-64 Linux with the pinned ELF, Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0 (59807616e, LLVM 22.1.2). The only Rust dependencies are the sysroot crates. The test executable uses synthetic callbacks and the system allocator. The static archive uses the prefixed allocator ABI adapted from `RE-006-i3915-twap-user-cancel/user.rs` and intentionally leaves external Rust and allocator symbols for a future link. Only the synthetic Rust fixture is executed. The target is parsed and interpreted from its files.

```sh
P=research/work-items/RE-006-i3915-makers
D=work/re006-i3915-makers
RUSTUP_TOOLCHAIN=1.95.0 python3 -B "$P/verify.py" --out "$D"
cmp "$P/results.json" "$D/results.json"
cmp "$P/comparison.txt" "$D/comparison.txt"
cmp "$P/transcript.txt" "$D/node.txt"
cmp "$D/rust.txt" "$D/node.txt"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

`offline.log` records the actual command flags, measurements and hashes. `results.json` records FDEs, exact addresses, call/slot resolutions, parsed exception tables, data references, relocation tuples, unmasked differences and coverage gaps. `comparison.txt` holds raw target and unplaced Rust instruction bytes and operands. The two fixture outputs agree byte for byte. One copy appears in `transcript.txt` and both are regenerated in the scratch directory alongside the ordered inputs `cases.txt`. The verifier refuses a wrong target digest and non-Linux or non-x86-64 Rust hosts.

## Observed frames and references

All addresses below are image VAs, with file offsets and CIE/FDE locations recorded in the JSON. Each body decodes from its own exact FDE start to the exclusive end, with every internal jump checked against an instruction start. Both makers have 445 instructions, 35 call instructions and 15 LSDA call-site records. Both constructors have 234 instructions, nine calls and no LSDA.

| Maker and end | Direct calls into maker | Constructor and end | Priority callee | LSDA |
| --- | --- | --- | --- | --- |
| `0x5911dd0..0x591273f` | `0x5902f5b`, `0x590306b` | `0x50bdcd0..0x50be0e8` | `0x57ccb40` | `0x3d8064` |
| `0x5912740..0x59130af` | `0x590acbb`, `0x590adcb` | `0x50be0f0..0x50be508` | `0x57ccf00` | `0x3d80c8` |

The caller census scans rel32 call candidates, then decodes each candidate from its enclosing FDE before accepting it. The two enclosing match bodies start at `0x5901dd0` and `0x5909b30`. Constructor call sites are `0x591241b/0x5912435` and `0x5912d8b/0x5912da5`. The verifier follows the memory references through ELF RELATIVE entries, checks the memcpy GLOB_DAT import and the unwind PLT thunk and JUMP_SLOT. It traces the three indirect calls through R15 to the loaded memcpy slot. It also checks the 16 zero bytes at `0x4553c0`, the result diagnostic string, the error and once vtables, and both source anchors. The option failure location is `l1/src/book/book/impl_insert_order.rs` line 744 column 91. The result failure location is `l1/src/dex_registry/clearinghouses.rs` line 11 column 29. These checks cover the references, without equating the external implementations.

## Interpretation and Rust model

`lib.rs` takes a maker row, exchange view, taker row, asset and remaining lots. The observed hidden result pointer is RDI, followed by the five arguments in RSI, RDX, RCX, R8 and R9 starting with the asset. Layout assertions check all fields accessed here. Unread spans, other error variants and the inactive extra payload only describe the layout constraints. The names below are inferred from how these fields are used.

- The exchange selects a clearinghouse by unsigned asset division by 10,000 with stride `0x510`. Its vector pointer and length lie at `+0x7c8/+0x7d0`. The second layout moves these and the fee tracker and mode by `0xb70`. The clock remains at `+0x60`. A missing clearinghouse reaches error `0x156` even when no lots remain.
- The `0x2a8` result starts with optional fill tag 2, reject niche `2^63 + 27` at `+0x278`, input remainder at `+0x298` and reason 3 at `+0x2a0`. Equal 20-byte addresses or two positive reserved checks give reason 2. Reduce-only uses position sign and unsigned magnitude, including the most negative i64. Invalid direction or zero gives reason 1 and checks the initialization state. A strict reduction below both input quantities also sets 1.
- Maker capacity truncation sets reason 0. Taker truncation records the cap as the new remainder and uses the other limit to select reject 3 or 4. A nonzero partial fill can retain a rejection. Both maker and taker fee and capacity boundaries check the correct side, address, builder, tracker, price, argument flags and floating fee.
- Each constructor receives a 12-pointer context plus a side index. The returned `0x120` row holds position at 0, metadata at `+0x10`, optional priority at `+0x20`, absent extra at `+0x30`, optional builder at `+0xb8`, order ID at `+0xf0`, address at `+0xf8` and client data at `+0x10c`. Builders copy the active 32-byte rows, fee and address. Empty copies use the 8-aligned dangling pointer. Missing bids leave priority absent. A present bid with calculation failure yields a present zero. The charge uses executed lots after both caps.
- Missing special token, invalid product, conversion limit and rate failures return `0x10a`, `0x154`, `0x6d` and `0xb6`. Success is `0x1a2`. The product must fit below i64::MAX and conversion requires at most u64::MAX / 10,000 before multiplication by 100. A nonzero token price is assumed in the Rust projection. The test worlds have valid decimal scales and price tables.
- A fill contains two side rows followed by price, asset, quantity, checked product, zero, 12 clock bytes and side. The margin helper returns side flags at bits 0 and 8. Maker failure sets reason 0 and preserves any earlier cap. Isolated taker failure forces rejection 3 and zero remainder. The failed fill drops its clones in side order. The same owned copies survive a successful return until the caller drops the optional fill.

## Differential evidence and controls

`replay.py` uses the repository's static x86 interpreter. It interprets both maker/constructor pairs and the actual priority chain, including deque or B-tree lookup, quote conversion, token scaling, wide division and rounding. It also interprets pair, participant and optional-fill destruction at `0x5b118c0`, `0x50ee900` and `0x594a010`. Synthetic boundaries supply position, reserved status, fee, capacity and margin decisions. The once, diagnostics, unwind boundary, allocation and memory copy services are controlled. Their arguments are checked. `fixture.rs` independently drives the Rust path with the same boundary values. Input ownership, clone allocation size, row contents, active fields, call order and release order are checked. The comparison excludes inactive option payloads and padding.

All 1,316 paired rows agreed over 1,054,638 interpreted instructions, with 1,888 releases of nonempty clones. Input rows follow the `Case` field order. Transcripts give reason, rejection, remainder, active fill, events before result disposal and releases on disposal. For each side the seven fields are role, position, order ID, metadata, priority, client presence and builder row count. Role 0 is maker and 1 taker. The event alphabet uses lowercase for maker and uppercase for taker, with r reserved check, f fee, l limits, p position and d release. M carries the complete fill seen at margin validation. A leading ! indicates a caught fault.

The fault checks use synthetic transfers to the decoded landing pad for the actual active call site. They exercise cleanup code, without running the target's unwinder. Six additional double-fault controls take the three cleanup abort pads per maker. Two separate artificial positive owned-status cases check the otherwise inactive release. Sixteen allocator controls force impossible row counts or null allocation. None of these 24 extra cases count toward paired agreement. The 24 independent single-byte corruption controls all changed the transcript or violated a field/ownership invariant.

| Per body | Paired instruction coverage | With extra controls | Branch destinations observed |
| --- | ---: | ---: | ---: |
| Maker | 438 / 445 | 443 / 445 | 49 / 52 |
| Constructor | 228 / 234 | 234 / 234 | 26 / 30 |

The unvisited maker instructions are the jump after a nonreturning option failure and its UD2 target. Two unused conditional edges require an invalid first position tag. The third would require a valid taker inside the single-side failure path after maker validity. The four missing constructor edges mix zero and nonzero lengths after guarded byte-size multiplication. These limits are preserved in the JSON.

## Native comparison and next question

Two clean static compilations reproduced all six selected sections and their relocation tuples. The two 2,415-byte maker targets emitted 2,305 bytes each. The native candidates factor copying, drop glue, branches, register and stack allocation differently. Maker and nested priority sections remain unplaced. The latter measured 956 versus 957 bytes. For each 1,048-byte constructor the verifier applies only its nine real Rust ELF relocations using the declared priority and diagnostic calls and validated GOT slots. It checks all nine call encodings and compares the entire body without masks. All instruction boundaries and mnemonics agree. Exactly 36 bytes across 18 stack displacements differ. Rust places the 112-byte priority result at RSP+0x90 and copies the error to RSP+0x100. The target reverses those slots. The verifier retains every difference. A separate early-return error ownership trial in scratch produced 1,053 bytes, retaining the opposite slot order but duplicating a success assignment.

Native identity, full helper semantics, all call-target implementations, Rust metadata identity, real unwinding, runtime behavior and whole-node equivalence remain open. The next focused question is which error ownership pattern both preserves the common continuation and yields the target stack allocation. A separate maker follow-up should recover pair drop factoring before changing any coverage record.
