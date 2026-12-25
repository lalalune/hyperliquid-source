# RE-007 #3916 · Two admission lookups before the cached fold

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `35e1f98ed210f6f29a098700b47c42a10d8479a0`. Worker nested-risk-073.

Can the existing dependency-free `fold_l1map` child explain both inline
lookups on the non-sentinel branch of 0x44868f0? The
[exchange comparison](../RE-010-node115-exchange-perp-caps/README.md)
already tests decisions. The [registered folds](../RE-007-node115-asset-notional-folds/README.md)
use a separate AssetMap. Here we compare compiled child expressions against
two unregistered caller regions, including the second map behind a pointer.
The old parent extent mismatch stays superseded.

## Observations

The .eh_frame record at 0xebcca4 describes 3239 bytes starting at
0x44868f0. Following the taken edge at 0x4486d23, R15 comes from
[entry RDX], RBP holds bit 63, and the three reaching R11 loads all use
the saved RSI slot at stack +0x10. Call this R11 value S. The code saves
the same key at stack +0x78 and +0x40. Both of the following regions have
12 matching path summaries against the same compiled probe.

| Entry | Map | Small call | Hit | Miss | Instructions / bytes |
|---|---|---|---|---|---|
| 0x4486de3 | S+0xf0 | 0x4486efe | RBX gets value | RBX gets zero | 63 / 265 |
| 0x4487162 | [S+0x4a0]+0x30 | 0x4487201 | RAX addresses value at join 0x4487241 | jump to 0x4487272 | 56 / 223 |

The second hit preserves the first result. At 0x4487248 the saved price
multiplies RBX with a signed overflow exit. The code adds stack +0x20,
also checked, then reads [RAX]. A negative limit takes a separate branch.
A signed greater-than exits. A missing limit bypasses that comparison
even when the first result was present. The next size addition uses RBX
and R10. The call at 0x4487492 receives S in both the iterator and the
second capture, with R15 in the cached key slot. The fold takes +0xf0
from the second capture and calls 0x45547e0 at 0x37c1626. Thus the
first map is shared with the aggregate lookup. The indirect second map
does not provide the aggregate sizes.

Size, limit, price and asset are inferred names. This identifies a common
lookup shape and its consumers. The limit's signedness and Rust source
type cannot be recovered from this layout comparison alone.

## Method and limits

`src/node115-risk-asset-ntl-fold/l1map/Cargo.toml` defines the real child.
The parent `other::sz_of` is a build probe for get plus zero fallback.
Neither the probe nor its anchor represents a production entry point.
The verifier builds the locked workspace with Rust 1.95.0, extracts
the two relocatable sections from saved ThinLTO objects and logs their
hex and relocation. The PLT32 symbol resolves by name to a relocation-free
289-byte helper identical to the search FDE. Both caller call destinations
are decoded independently. No operands are transplanted. The registered
616-byte fold still has 27 raw differences inside 28 relocation bytes
against the earlier packet's source.hex. The helper and fold already have
owners. Neither caller region is a whole-function registration candidate.

The verifier decodes complete FDEs, checks direct jump boundaries and
walks backwards for register definitions. Fold input analysis starts
at 0x4486dd9. An unrestricted backwards walk also found 0x448701a
writing R15 on another path, including apparent fallthrough after the
call at 0x4487418. No global claim about that path is required.

Static expression comparison cuts loops at node entry and key scan.
Each summary records predicates and the next live tuple or result.
The tree comparison covers the unsigned ordering byte, exhausted node,
descending edge, height borrow and value address. The deque comparison
checks the helper arguments, low tag bit, logical bounds, conditional
capacity subtraction, stride 16 and value displacement 8. Register names,
map base and spill slots are local to each region. For the second map
the verifier compares the pointed-to load on success and uses zero as
a comparison marker for the skip edge. Its live RBX is checked separately.
A successful load remains a symbolic load even if its runtime value is zero.

This is a specialized static comparison of lookup expressions, assuming
valid Rust layout, usual register preservation, stable spills and the
observed operand widths. It abstracts prologues, epilogues and unrelated
state. It does not prove all machine flags, memory aliasing, upstream
reachability, unwinding or full caller equivalence. The 488 bytes count
visited instructions, with no aligned byte credit or gate change.
A future full admission rebuild would need the other branches and diagnostics.

## Files and offline checks

Only this README, verify.py, its stdout offline.log and MANIFEST.sha256
are added. Run from the repository root with the provisioned Linux tools.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-nested-risk-073-proof
python3 -B "$p/verify.py" >work/073-replay.log
cmp "$p/offline.log" work/073-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

The verifier invokes `cargo +1.95.0 rustc --offline --locked -j2 --release --target-dir <temporary-under-work> --manifest-path src/node115-risk-asset-ntl-fold/Cargo.toml -p recon -- -Csave-temps`.
It rejects a compiled section truncated within the call displacement,
a shifted size map and the price spill substituted for the limit key.
No captured executable runs. No shared source, registry or gates change.
