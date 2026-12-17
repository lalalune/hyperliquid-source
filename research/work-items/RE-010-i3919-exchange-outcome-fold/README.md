# RE-010 #3919 | Outcome settlement row projection at 0x294df30

Exchange, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 28db14324b plus the pinned vote fold. One rust-core specialization carrying the row
conversion in operation 3 of the [outcome handler](../RE-010-node115-outcome-handlers/README.md).
No gate requested.

## Evidence

Addresses are ELF VAs. The complete FDE [0x294df30,0x294e1c5) has
two direct E8 candidates in .text. Both are calls within the FDE
[0x2360b40,0x2360daa) at 0x2360b6f and 0x2360caf. The checker traces
0x2c5b781 in 0x2c59960 to 0x2784fc0, 0x278502a to 0x2cfb5e0 and
0x2cfb62a to 0x2360b40. Indirect callers remain possible.

| Site | Object field offset | Target | Inferred role |
|---|---:|---|---|
| 0x294df57 | 40 | 0x238a340 | first next |
| 0x294df92 | 99 | 0x238a340 | retry next |
| 0x294dfad | 126 | 0x2c5ecb0 | convert row |
| 0x294e0a2 | 371 | 0x29ec3c0 | release prior error |
| 0x294e1c0 | 657 | 0x63f0a50 | resume via PLT |

At 0x294dfa3 RSI comes from iterator +0x48 and RDX receives the
non-null next result. The callee writes to a separate result area.
At 0x294dfba the u16 tag 0x1a2 selects success. The projection reads
a word at +8, a double at +16 and a String-shaped triple at +24.
The output at 0x294e126..0x294e142 has offsets 0, 8 and 16 respectively.
The other branch checks the old residual tag at 0x294e096 and calls
the [shared error destructor](../RE-012-info-error-cleanup-115/README.md)
when occupied. The cleanup also installs the new residual before resuming.
The PLT jump through 0x64ee178 has a JUMP_SLOT for _Unwind_Resume.

## Implementation and comparison

The MIT probe collects Result rows after destructuring and rebuilding
the value. The 72-byte iterator, 112-byte error, key and value layouts
are hypotheses. The next and conversion bodies are opaque. The probe
does not implement settlement or establish the meaning of individual
error tags. Forwarding the same conversion result directly produces
a 419-byte fold. This shows the sensitivity to source shape and does
not uniquely identify the original syntax.

Two build directories agree on the 661-byte STT_FUNC and RELAs. Raw
agreement is 643/661 and 641/641 outside five PLT32 fields. Each is
four bytes with addend -4. Using the observed destinations above and
subtracting the field VA gives 661/661 after placement. No other
data or vtable operands occur here. The comparator rejects each
single-byte low-bit flip, each substituted symbol and both one-byte
extent changes. census.json retains both byte streams, the forwarding
control, parent mismatch, xrefs, symbols and frame bytes.

The 21-byte LSDA matches, including [367,375) with cleanup at +551.
The 32-byte CIE matches after placing the personality slot at 0x64efa28
(relative value 0x5cad7b0). The FDE after placing the CIE reference,
initial location and LSDA pointer matches except for the length and
four extra trailing DW_CFA_nop bytes (88 vs 84). Shifting each of the
three frame addresses by four breaks comparison. Full unwind and
helper identity remain open. The Vec collector 0x2360b40 is still
624 bytes against 618. Next resolve the distinct stack slots for
the two temporary 16-byte copies that share rsp+0x20 in the target.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2). The checker reuses the
[vote fold](../RE-010-i3919-exchange-vote-fold/census.py) object reader,
placement and controls. It invokes cargo +1.95.0 rustc offline and locked
with five jobs, release opt-level 3, overflow checks, ThinLTO, 16 CGUs,
saved objects and unresolved opaque helpers. Nothing built or captured
runs. Use --save only to regenerate comparison files.

```sh
p=research/work-items/RE-010-i3919-exchange-outcome-fold
python3 "$p/census.py" >work/outcome-fold.log
cmp "$p/offline.log" work/outcome-fold.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x294df30 --stop-address=0x294e1c5 artifacts/node/115/hl-node
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
