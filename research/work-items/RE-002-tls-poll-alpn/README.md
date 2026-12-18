# RE-002 #11388 #3929 · Hyper TLS normal future at 0x15d09e0

Foundation / vendored-crates, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c9b8feed06 with the lane's earlier RE-002 comparators. All addresses
are ELF VAs. Does the OpenSSL error layout explain this poll's five
fixed-byte differences independently of dependency version changes?

## Observations

The [caller analysis](../RE-002-node115-dep-forks-hyper-tls-fork-proof/)
pairs this poll with the 882-byte FDE at 0x15d0660. Its LEA
`48 8d 15 7a 06 e3 04` at 0x15d08ff selects 0x6400f80. The table
has drop 0x15dbe70, size 296, alignment 8 and an R_X86_64_RELATIVE
poll slot at 0x6400f98 pointing to [0x15d09e0,0x15d14eb). The two
PC32 fields at +2414 and +2427 select 0x6401038, a Location for
`z_forks/hyper-tls-fork/src/client.rs` at 127:19. The public object
has 135:19. Four other Locations agree on line and column with
tokio-native-tls. No path normalization is applied to data.

## Compiler comparison

[build.sh](build.sh) uses the existing locked hyper-tls 0.5.0 and
Hyper 0.14.16 harness with hyper/stream, tokio-native-tls 0.3.1,
native-tls 0.2.18 and openssl 0.10.82. Both versions of the probe
use the same path dependency, Cargo lock, two root CGUs, opt-level 3,
ThinLTO and overflow checks. Only the gated build adds the existing
alpn_wire_format feature condition to the AlpnTooLong variant and its
two match arms. Neither ALPN feature is enabled. This is a source-level
experiment on a licensed local copy of native-tls. It models the
smaller error enum seen in [the 0.2.14 probe](../RE-002-tls-native-error/).
It does not identify a particular private patch or release.

Two target directories reproduce both complete STT_FUNC bodies,
relocations and reported comparisons. The [baseline](baseline.bin)
has 2,569/2,827 equal bytes. The [gated build](poll.bin) has 2,574,
including all 2,547 bytes outside 70 four-byte PC32, PLT32 and GOTPCREL
fields. Only offsets 1019, 1571 and 1930 change from 5 to 4, and 1102
and 1815 from 6 to 5. No immediate is masked. Dropping the first field,
shifting the target by one byte and flipping its first bit each fail.
The CFI instruction streams agree after trailing zero padding and
all 160 object LSDA bytes agree at the FDE's LSDA pointer.

[records.json](records.json) retains both comparisons, resolved operands
and helper measurements. The three table references select 0x469998
with offsets 0, 20 and 36. All 14 signed entries agree with the
object addends after adjusting for the group base and lead to decoded
instruction starts. The seven distinct external GOT names agree with
the ELF dynamic imports. Eight of 13 distinct directly called functions
with FDEs qualify in this build. The others have unequal extents.

| Target | Probe bytes | Node bytes |
|---|---:|---:|
| 0x15d1650 | 764 | 550 |
| 0x14cea00 | 582 | 156 |
| 0x14cdfd0 | 314 | 654 |
| 0x15da4d0 | 236 | 264 |
| 0x14c4a90 | 88 | 419 |

Only the poll is registered. No second credit for helpers or sibling
polls. The indirect calls, table methods, remaining GOT identities,
CIE, personality, LSDA extent, linked layout and complete dependency
graph remain open. No gate change. Next test whether the 0.2.14
connector at 0x15d1650 can be reproduced jointly with this poll,
then compare the distinct 2,216-byte poll at 0x294f520.

## Reproduce

From the repository root on Linux x86-64 with the locked dependencies
cached, GNU sed, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
Use fresh source directories work/i15src-a and
work/i15src-b and target directories work/ha and work/hb. The original
runs reused unrelated Cargo build products in those directories and
rebuilt the four affected crates each time. No target or probe execution.

```sh
p=research/work-items/RE-002-tls-poll-alpn
bash "$p/build.sh" a b
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, capstone, elftools; print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
python3 "$p/poll_tls.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

[offline.log](offline.log) includes tool versions, input and body hashes,
control results and helper extents. Use poll_tls.py --write to regenerate
the records and bodies, then register.py --apply and make catalogue.
