# RE-002 #11388 #3929 · Hyper's address override in two TLS connector callers

Foundation / vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base dd2f2e06a8. All addresses are ELF VAs with exclusive ends.
Does the [existing override patch](../RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch)
explain the size of the HTTP future allocated inside hyper-tls 0.5.0?

## Observations

The [connector pairing](../RE-002-node115-dep-forks-hyper-tls-fork-proof/README.md)
identified three callers. [call.py](call.py) decodes an incoming E8 from each
parent FDE, compares complete functions and follows the compiler's PC32
references to the error, HTTP and normal TLS future tables. In order, their
size and alignment pairs are (24, 8), (3744, 8) and (296, 8). Each table
has two absolute object relocations at 0 and +24. The corresponding
RELATIVE slots in #115 supply the drop and poll addresses tested here.

| Direct call | HttpsConnector::call | Root CGUs | Raw equal | Fixed equal | Fields |
|---|---|---:|---:|---:|---:|
| 0x16c1154 | 0x16d7df0..0x16d82b7 | 4 | 1112/1223 | 1103/1103 | 30 |
| 0x2cebba3 | 0x294f1a0..0x294f512 | 16 | 769/882 | 758/758 | 31 |

Total 1,881/2,105 raw, 1,861/1,861 outside 61 four-byte PC32, PLT32
and GOTPCREL fields. The compiler objects supply every field. Both FDE
instruction streams agree after dropping trailing zero padding and 88
object LSDA bytes agree per caller at the target pointers. The comparison
rejects a shifted start, bit flip and omitted first field on both callers.
The https literal, forced-error table header, imported memcpy and
SSL_CTX_up_ref names and three future table headers agree. A one-bit
size error fails for each table. The other GOT slots lead to FDEs.

At 0x16d7df0 field +1014 selects 0x640a620. Both 0x16dc0f0 (drop)
and 0x16d82c0 (2065-byte poll) qualify in this same build. At
0x294f1a0 field +674 selects 0x6440d68. Drop 0x29e74c0 qualifies.
Poll 0x294f520 remains 2081 vs 2216 bytes. Both URI drops, both
error future drops and both error polls qualify. The HTTP table
fields +900 and +576 select 0x640e908 and 0x6446298. Their drops
are 158 vs 257 bytes. Their polls are 10849 vs 10479 at 0x17457f0
and 10849 vs 5380 at 0x2a64e20.

The direct call at 0x15ce944 selects a third FDE at
0x15d0660..0x15d09d2. The same 882-byte object qualifies there too,
but the normal and error drops are 378 vs 312 and 137 vs 106.
The normal poll is 2081 vs 2827. Hold this twin and count only the
copy whose drops agree. No extra registration for helpers.

## Compiler controls and inference

The [probe](probe.rs) retains a concrete Service::call without issuing
requests. All six builds use the same [lock](probe.lock), manifest and
hyper/stream feature. Each uses a local copy of licensed Hyper 0.14.16,
hyper-tls 0.5.0, native-tls 0.2.14 and openssl 0.10.73. Only Hyper is
varied. Release ThinLTO, overflow checks, opt-level 3, save-temps and
the package codegen unit override are explicit in [build.sh](build.sh).
Two Cargo target directories reproduce the reported bodies and records.
The directories had unrelated cached dependencies.

* [Stock](stock.bin) gives 3392 bytes for the HTTP future. At four units
  the call is inlined into the 846-byte probe entry. At 16 units the
  standalone caller is 870 bytes. It subtracts 0xec8 from RSP at +10.
* [Override](override.bin) passes the owned URL and optional address
  through ConnectingTcpRemote. The 16-unit caller now probes a page at
  +10 and reserves a further 0x28 at +25. Its allocation and copy sizes
  at +497 and +528 are 0xea0. Both caller extents and fixed bytes agree.
* [Shared URL](shared.bin) changes the patch's String to Arc<str> and
  converts the URL at construction. The HTTP future shrinks to 3704.
  The 16-unit body returns to 870 bytes. At four units it still spans
  1223 bytes, but 223 fixed bytes differ. Only 888 bytes agree raw.

This supports the owned-URL layout hypothesis. The comparisons cannot
uniquely recover the field types, original codegen units or fork source.
The HTTP and larger TLS polls, HTTP drops, recursive callees, trim_matches,
remaining GOT identities, forced-error methods, CIE, LSDA extent and
whole link remain open. No gate change. Next compare the 257-byte HTTP
drop at 0x174d9c0 jointly with 0x16d7df0.

## Reproduce

From the repo root with cached public sources and fresh work/i26call-*
directories. The [offline log](offline.log) gives tool versions, root
hashes and helper comparisons. [Records](records.json) retain all fields,
body hashes, failed comparisons and the held twin. No probe or node runs.

```sh
p=research/work-items/RE-002-tls-override-call
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, capstone, elftools;print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum -c "$p/inputs.sha256"
python3 "$p/call.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate with call.py --write, register.py --apply and make catalogue.
