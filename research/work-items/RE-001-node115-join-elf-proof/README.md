# RE-001 #3929 · Node #115 unwind join across 0x5d249be..0x5d249c4

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. This packet owns only
the boundary evidence, verifier, offline output and manifest here.

## Question and observations

Does the four-zero island listed by [gap classes](../RE-001-fde-gap-classes/README.md)
participate in the surrounding control flow? The [release audit](../RE-002-i3929-release-plt-and-text-gap-audit/README.md)
groups this six-byte interval with padding by byte class. The following
evidence resolves the local execution boundary independently of that heuristic.

* The authenticated ELF's header table points to adjacent unwind records
  at section offsets 0x343808 and 0x34381c. Their decoded ranges cover
  158 and 169 bytes. The first ends at 0x5d249be. Two NOPs and four zeros
  precede the next entry at 0x5d249c4. All six bytes also occur at offset
  0x48be in the earlier [BLST 0.3.17 linked assembly](../RE-002-node115-blst-portable-link/README.md).
  The entire 51,449-byte reference slice agrees without normalization.
* Linear decode of all 132 FDEs starting in that slice gives 12,611
  instructions. The 15 direct call/jump references into the pair and gap
  are listed in [offline.log](offline.log). On the fallthrough arm of
  0x5d23aae, the caller at 0x5d23aa0 contains 11 calls to 0x5d24920
  and two to 0x5d249c4. There are zero direct edges into the gap.
* From the first helper entry the unconditional jump at 0x5d249ba skips
  both the F3 C3 return at 0x5d249bc and the six gap bytes. It enters
  the second helper at its start. The latter's conditional backedge
  targets 0x5d249e1. Its fallthrough restores RSI and returns at 0x5d24a6b.
  Traversal from both roots reaches 325 of 327 FDE bytes.
* Six pushes and a 0x458 subtraction lower caller RSP by 1160 bytes.
  Each of the 13 return PCs has CFA = RSP + 1168. In both helpers the
  decoded CFA is RSP + 8 and the return PC lives at CFA - 8. The jump
  preserves RSP. The store at 0x5d249dc and load at 0x5d24a66 therefore
  use the caller's pre-call RSP as an RSI scratch slot one word above
  the return PC.

## Interpretation and limits

Keep both FDE starts. The second entry serves both direct calls and a
tail transfer. Treat the six bytes as skipped inter-body fill for these
paths and the preceding two bytes as an unreachable return from these
roots. The zero word's intended purpose remains unknown. BLST names
`__ab_approximation_62` and `__inner_loop_62` come from the
[prior symbol comparison](../RE-002-node115-blst-ctq-inverse-mod-384/windows.tsv).
No version exclusivity, external or indirect xref closure, loop termination,
runtime behavior or arithmetic claim. The caller walk assumes returning
calls restore RSP and excludes the taken dispatch arm. Existing windows
node115-native-w2-0013, 0017 and 0018 already cover these bodies.
No new implementation window, ownership credit or gate change.

## Evidence

Run from the checkout root on Linux AMD64 with the versions in offline.log.
The independent static verifier uses pyelftools 0.32's private single-record
parser. It never executes target or reference bytes. After authentication,
four private mutations exercise structural checks independently of the hash.
They change the right FDE's CFA, redirect the jump into the zeros, change
the zero word and displace the RSI store, respectively.

```sh
p=research/work-items/RE-001-node115-join-elf-proof
python3 -B "$p/verify.py" > work/join-elf-replay.log
diff -u "$p/offline.log" work/join-elf-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
