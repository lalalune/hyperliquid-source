# RE-012 #3921 · What does the coin answer pass in r8 and r9?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static result for
`activeAssetData` at ELF VA 0x2b7ca30. MIT. Only this packet changes.

## Evidence

[Before](before.log) retains the coin rows from RE-015-i3921-functions-r3a-115/README.md
and RE-015-i3921-functions-r4a-115/offline.log, then the relevant line from
`src/hl-node/src/http_server/active_asset_data.rs`. R4a's defaults.rs calls
the lookup “tier” and its user.rs models the argument as Some(tier).
R4a could not distinguish a separate u64 from an option by caller codegen.
RE-012-i11361-active-asset-data already identifies another balance as a
possibility and excludes higher account classes from its reply comparison.

[Trace](trace.log) follows the disputed pair through the consuming add.
Offsets are ELF VAs, with .text file offsets VA minus 0x1000. The replay
looks up four .eh_frame_hdr entries, reads the actual FDE PCs and lengths,
hashes the full bodies, decodes selected spans and resolves four RIP calls
through unique R_X86_64_RELATIVE records. No operand masks.

1. At 0x2b7ccd8 the lookup 0x2c65980 receives ecx=0. On return r8=1
   and r9=rax go to 0x2ed5b30 via 0x64e77b8. The original user goes in rcx.
2. The builder stores both words at rsp+0x118/120 and captures their
   address at rsp+0x58. The closure base is rsp+0x30. Both calls with
   esi=0 and 1 pass this base to 0x2ef3f00.
3. At 0x2ef3f5b the closure dereferences field +0x28 and copies 16 bytes
   to the outgoing stack. Slot 0x64e5b20 resolves to 0x447fe90. Return
   address, six pushes and 0x208 local bytes put those words at +0x240
   and +0x248. At 0x44802a8 the first goes to callee-saved r12.
4. On the cross calculation path r14 starts at zero. After 0x3beb980,
   bit zero of r12 selects the second word instead of zero. The first
   output word at +0x130 receives that signed adjustment in registers.
   On overflow the wrapped sign mask XOR i64::MIN yields MAX for positive
   overflow and MIN for negative overflow. The selected value survives
   the call to 0x4524e40 in rbx on normal return and rejoins at 0x4480351.

## Interpretation and limits

The successful coin call supplies a **present signed extra balance** to
both sides. This fits `TradeRequest.extra_balance: Option<i64>` and
`value.saturating_add(...unwrap_or_default())` in
`src/exchange/src/perp_trade_limits.rs`. The HTTP reconstruction passes
None. For base 5 and a hypothetical lookup of -7, the target arithmetic
gives -2 while None gives 5. A zero lookup hides the difference.
These are synthetic arithmetic inputs. No claim that a particular state
produces -7 or changes a JSON reply. The source type spelling remains open.

[balance.rs](balance.rs) compares the arithmetic projection against a
wrapped-sign/overflow model on 49 input pairs for each tag, including both
limits. It omits helper effects. Trace mutations test exact comparison only.
Static dataflow assumes normal SysV returns and intact captures. The trace
is selective, with no full CFG proof, lookup reconstruction, overflow helper
effects, vtable or whole-ELF closure. No new body match, registry or gate
claim. The 893-byte five-run mismatch remains. Next isolate a nonzero
lookup from a higher-class synthetic row before changing the HTTP handler.

## Offline replay

From repository root on macOS arm64 with Python 3.12.14, Capstone 5.0.7
and rustc 1.95.0 (59807616e). No Cargo, linking or execution of target code.
The object is disposable. [Results](after.log) record both checks.

```sh
p=research/work-items/RE-012-i3921-115-2b7ca30
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -I -B "$p/replay.py"
out=$(mktemp -d)
rustc +1.95.0 --target x86_64-unknown-linux-gnu --emit=obj --crate-type lib "$p/balance.rs" -o "$out/balance.o"
```
