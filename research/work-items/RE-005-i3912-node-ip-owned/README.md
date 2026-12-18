# RE-005 #3912 · Validator profiles and owned MessagePack action writers

Component `action-wire`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `8e5c836fd428db0278924fae5cbf56552a7730f4`. Static analysis only.

Can the two validator action paths be reproduced through their nested profile
writers, and can we distinguish the owned writer from similar compiled bodies
with different callees? The same check covers the vote digest and empty
reassessment arms of the owned Action dispatcher.

Only three comparisons contribute new windows. The following ELF VAs already
have node115-dcopy rows in exact-copies-differing-callees.json on fd44fbf7cf
and are retained here solely as independent checks of the selected builds
and their call targets.

0x422fee0, 0x44b2ac0, 0x44b3e20, 0x44c4cb0

## Observations

Each interval is a complete .text FDE in ELF VA coordinates, end exclusive.
The caller column gives the direct call site. `census.json` records
the enclosing FDE, call bytes, Rust symbol, literals, relocation operands,
helper comparisons, CIE and CFI bytes.

| Function | Caller | Range | Raw equal | Equal outside relocations |
|---|---|---|---:|---:|
| CValidatorProfile | 0x44b4114 | 0x4226b30..0x4226da6 | 548/630 | 546/546 |
| CValidatorProfile | 0x44b2d82 | 0x4227790..0x4227bf4 | 1056/1124 | 1044/1044 |
| NodeIp | 0x4126cab | 0x422fee0..0x422ffda | 238/250 | 234/234 |
| CValidatorAction | 0x4128bd2 | 0x44b2ac0..0x44b30eb | 1451/1579 | 1451/1451 |
| CValidatorAction | 0x4128232 | 0x44b3e20..0x44b41f0 | 840/976 | 840/840 |
| voteAbciDigest | 0x36b663d | 0x44c4cb0..0x44c4fef | 780/831 | 779/779 |
| reassessFees | 0x36b50a6 | 0x46d7060..0x46d712b | 191/203 | 191/191 |

* The two outer field writers check a flag at +0x1b or +0xb before
  emitting a key. The action serializers distinguish register,
  changeProfile and unregister. The change path passes node_ip, name,
  description, unjailed, disable_delegations, commission_bps and signer.
  At 0x4126c99 the optional IP discriminant 1 passes the bytes at +1
  to NodeIp. The other path writes nil (0xc0).
* At 0x422fef8 and 0x422ff08 the owned writer emits 0x81 and 0xa2,
  then 0x7049 little endian at 0x422ff20 (Ip). Three capacity branches
  reach 0x43bd910. The payload call at 0x422ff31 reaches 0x466f920.
  Registration also reaches 0x466f920 directly from 0x422787e.
* The other profile calls 0x466f3b0. At 0x4226c21 and 0x4226c66 it
  loads string pointer/length pairs (+8/+16 and +32/+40) before testing
  whether to emit name and description. The profile key is
  delegations_disabled, distinct from disable_delegations on the change path.
* The 0x36b3f80 dispatcher advances the vote payload by eight bytes
  before preparing the tag. Its reassessment block starts at 0x36b5045
  with the Action literal and omits that advance. The vote arm selects
  0x84 or 0x94, calls through GOT 0x64e4d08 (RELATIVE to 0x2eabb50)
  and calls the signature serializer at 0x46e1690. No signing is performed.

## Reconstruction and controls

The driver uses the MIT `src/node115-alt-trading-action-serialize` crate
and the locked RE-010 rmp 0.8.14 harness. The local profile derives from
the crate's validator.rs. Plain String fields reproduce the early loads.
A separate one-variant IP type in the registration profile permits the Ip
wrapper to inline there while the optional change field retains NodeIp.
These types and codegen unit boundaries are hypotheses. The original crate
alone yields 614 and 1064 B for the profiles. Sharing NodeIp with change
yields 630 and 940 B, including an outlined call instead of the inline tag.
The local module yields 630 and 1124 B. For the vote and reassessment arms
the module gives 828 and 200 B. The original and flat builds respectively
give 831 and 203 B. All builds use 16 CGUs.

Four unlinked body hashes also occur in earlier packets. Each candidate here
comes from its own compiled symbol with its actual relocations. The prior
rmp0814 packet withheld 0x44c4cb0 when reusing the vote body. Its comparison
peers 0x29aba80 and 0x5924fd0 call 650 B string writers. The new build calls
a 532 B writer equal outside relocations to 0x41c6610. Similarly the NodeIp
peer calls a 974 B IPv4 writer against 995 B here, and the owned validator
peers call 940 B profiles against 1124 B. For 0x44b3e20 the peer's profile
also matches after masking. Following its IPv4 call distinguishes 1139 B
from the rebuilt 1006 B. `distinguish()` tests these six negative controls.
No peer or library helper is registered by this packet.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
GNU nm 2.42, rustc and cargo 1.95.0. Use fresh work directories. The build
uses offline locked dependencies, ThinLTO, optimization level 3, overflow
checks and saved objects. Neither ELF is executed. See offline.log for the
build sizes (shortened symbol names) and comparison output.

```sh
p=research/work-items/RE-005-i3912-node-ip-owned
bash "$p/build.sh" work/v4a
bash "$p/build.sh" work/v4b
python3 -B "$p/census.py" --builds work/v4a work/v4b
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Add `--write` to the two-build command to recreate bodies.bin and census.json.
Registration uses `python3 -B "$p/register.py"` then `make catalogue`.
The checker imports the tagged-order-arms packet's ELF and helper functions.

## Results and limits

Seven relocation-qualified, zero raw-identical, zero unmatched in this
selection. Both builds agree on 5593 object bytes, 5104 raw equal to #115.
All 5085 bytes outside 127 four-byte PC32, PLT32 and GOTPCREL fields agree
in both the unlinked and linked bodies. Each unmasked byte flip and short
extent fails. Masking alone accepts corrupted destinations, so all 127
bindings are checked separately. The CIE and FDE programs agree excluding
the CIE reference and initial PC. No LSDA or vtable call in these seven.

Five helper lengths still differ (compiled/target). The hex writer at
0x2eabb50 is 558/398, unsigned integer writers at 0x3d51450 and 0x3d517e0
are 926/901 and 1966/626, the string writer at 0x41c6110 is 1261/1270 and
the signer field at 0x4309320 is 107/169. Aligned direct helpers match
outside their own relocations. Transitive bindings, helper unwind metadata,
final placement, full behavior and the whole-component denominator remain
open. No gate change. The signer field already has a separate
169 B comparison in RE-010-i3912-direct-action-serializers. Both bodies
check the key flag. The 107 B candidate tail-calls the newtype serializer
where #115 inlines the 42-byte hex buffer and uses the GOT call at
0x4309385. Next isolate that inlining decision in the profile build.
