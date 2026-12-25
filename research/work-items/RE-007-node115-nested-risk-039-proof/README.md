# RE-007 #3916 | #115 spot value reporting in two account callers

Risk, Linux AMD64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference checkout 91fcc29cc492e69603a187bfca572386dc39fd7f.
Packet only. README records the finding, verify.py checks the ELF, offline.log
holds its raw excerpts and results, MANIFEST.sha256 covers those three files.

## Question and prior evidence

Does the kind-zero report modeled by src/node115-risk-spot-value/ext
imply that an overflowing spot total can feed the caller's signed threshold
comparison? The dependency-free child is a track_caller black_box probe
used by Wei::add_assign, with no production recorder. The spot-sum packet
(RE-001-i3914-l1-shared-ownership-spot-sum) listed six calls. RE-004
node115-vlm-accounting/spot-base studied 0x560eb10. Here the other layout
at 0x560dd90 is checked against the entire sibling, including the distinct
report sites, sign exit and threshold fields. No new call count claimed.

## Observations (ELF VAs)

The verifier reads pcrel FDE records with indexed CIEs, checks full linear
decode and in-body direct branch boundaries. Both 3456-byte callers have
698 instructions and 102 immediate branches each. Of 3456 aligned bytes,
3280 agree raw. All 176 differences lie in 87 four-byte operands. 38 RIP
references and 15 direct calls resolve to equal destinations. 31 non-RIP
displacements increase by 0xb70 in the first body. Three direct calls have
different targets (pairs in offline.log). No masking or code modification.
Capstone 5.0.7 reports disp_size 2 at 0x560e5b0 despite the trailing disp32.
The verifier checks the signed four bytes from disp_offset against the
decoded displacement for every changed memory reference.

For each first-body VA below, add 0xd80 for its sibling instruction.
At 0x560e478 the helper differs (0x5ab80d0 vs 0x5ab7f60). Its return
is saved through RBX. The bound at R12+0x790 stays fixed. At 0x560e4b8
slot 0x64e7b60 calls 0x3bf4cb0 with R12+0x80, a stack copy of 20 bytes
from R15, and R12+0x4648 (peer +0x3ad8). Array pointer/count offsets
+0x1338/+0x1340 likewise become +0x7c8/+0x7d0.

* At 0x3bf4edb the unsigned add takes carry to 0x3bf4f0b. Kind zero
  and qtys/mod.rs:833:1 go through 0x64e4ea8 to 0x4524e40. On return
  the repeated carry selects all ones into the continuing RBP sum.
  The iterator exhaustion edge at 0x3bf4e1d returns RBP in RAX.
* TEST/JS at 0x560e4be sends **any** high-bit result to 0x560eaeb,
  with the Result unwrap error text, mod.rs:847:1 and call via
  0x64df6a0 to 0x1680c30 ending the FDE. This includes all ones.
  A high bit alone does not establish prior carry.
* Only the clear-sign path spills the value at RSP+0x130. Zero count
  selects zero R14. The row loop signed add at 0x560e643 branches on
  overflow to a saturating recomputation and kind zero, mod.rs:834:1,
  then advances by 0x510. At 0x560e71c the saved spot value plus R14
  has a separate JO to 0x560eab2. The wrapped sign mask XOR MIN selects
  MAX on positive overflow. This reports kind zero, impl_ntl.rs:16:1
  and rejoins at 0x560e725. All three reports share the recorder.
  Its fast path at 0x4524e7e copies file and line (20 bytes), omits
  column and forwards DIL as EDX to 0x3cded00.
* On this path tag 0x187 at 0x560e77a requires both unsigned helper
  result below +0x790 and signed total below +0x798. Equality at either
  comparison bypasses the store. The packed divisors are 100 and 1000000.

## Interpretation and limits

Thus a returning saturated fold takes the unwrap path before adjustments.
A positive overflow in the final signed combination instead resumes with
MAX, which cannot be below a signed threshold. The two reports have
different downstream effects despite identical kind. This assumes ordinary
AMD64 register preservation, returning reports and normal iterator exit.
No assertion about reachable balances, row valuation, helper equivalence,
unwinding or complete caller semantics. Next resolve the differing helper
at 0x560e478 before assigning units to its result.

The seed catalogue was empty. Neither caller nor fold has a registered
window at entry. Recorder registration has 265/369 raw equal bytes, route
0x3bf61d0 has 754/836. This is static peer evidence only. No compiled
Rust excerpt, new implementation membership, registration or gate claim.

## Reproduce from repository root

    make doctor
    make verify
    p=research/work-items/RE-007-node115-nested-risk-039-proof
    python3 "$p/verify.py" >work/039-replay.log
    cmp "$p/offline.log" work/039-replay.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Both make checks passed on the reference checkout before packet staging.
Earlier 9db3ecb8aeb997a60d0e196669550811521923cf failed make verify
on the unrelated src/exchange/src/perp_trade_limits.rs digest.
Versions appear in the log. Python assertions required. Controls redirect
a parsed recorder relocation to the real fold and flip one line bit in a
copied Location record after digest verification. Both must be rejected.
Offline only, no target execution. Integration reviewer owns public PR checks.
