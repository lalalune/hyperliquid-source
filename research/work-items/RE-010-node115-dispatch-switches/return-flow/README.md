# RE-010 #3924 • Normal return from the inner switches

Action-dispatch, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 5bf61d67eb68895399cee14604ca4183c91a4ec5.
Static observation and Rust comparison. No gate or registry change requested.

## Replay at repository root

```sh
q=research/work-items/RE-010-node115-dispatch-switches/return-flow
sha256sum -c "$q/inputs.sha256"
python3 "$q/returns.py" > "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Python 3, Capstone 5.0.7, rustc 1.95.0 (59807616e), edition 2021,
opt-level 3, overflow checks enabled. Parent verify.py compiles the independent
dispatch.rs through roots.rs twice with slots.rs as an rlib, without Cargo.
Only the synthetic Rust tests execute. Replay rewrites returns.json.

## Evidence

Previous result-flow stopped at the timer join. This checks both 92-cell
tables (0x60a360, 0x927b08), reuses the parent first-call and argument
checks and follows all direct branch alternatives to that join. Each
switch has 109 structural paths, counting 13 result branches and four
guard splits beyond the 92 entries. Calls are assumed to return normally.
The 76 full-reply handlers per switch receive rsp+0x70 as their first
argument. The remaining entries are the 13 conversions, two unit handlers
and noop. The saved output pointer is in rbx.

| Switch | ELF FDE, half open | Timer comparison through ret | Rust object offsets |
|---|---|---|---|
| direct | 0x2bdbaa0..0x2bdcb65 | 0x2bdc94e..0x2bdca07 | 0xe2c..0xee5 |
| timed | 0x55f99b0..0x55faa79 | 0x55fa862..0x55fa91b | 0xe30..0xee9 |

The ebp sentinel 1,000,000,000 skips the end clock and elapsed call.
Otherwise clock(1) supplies rax/edx. Both builds pass the end pair before
the saved r14/ebp start pair. Target end/start stack offsets are 264/240,
Rust 240/256. Both paths converge on eight ordered destination lanes
covering all 128 reply bytes, then return the output pointer in rax.
The checker rejects a changed clock displacement, bypass edge and output
lane independently for each router.

## Comparison limits

returns.json retains unmasked bytes of the complete common exit and every
difference. ET_REL raw agreement is 164/185 direct and 166/185 timed.
Placing each exit at its observed join and applying the two checked PLT32
relocations to FDE starts 0x5c842e0 and 0x5c84210 gives 172/185 in each.
All four five-byte calls agree under that placement. Six stack operands
and the frame release (0x118 target versus 0x128 Rust) explain the 13
remaining differing bytes per exit. This placement is conditional on
the join address. Whole functions still differ by 120 bytes each.
No masks, whole-function byte credit, callee identity, padding validity
or unwind claim. Next check the cleanup landing pads and release calls
against the exception tables for these two FDEs.
