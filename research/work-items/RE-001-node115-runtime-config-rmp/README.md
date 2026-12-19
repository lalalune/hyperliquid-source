# RE-001 #3929 · Time lock and heartbeat MessagePack writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99ca2fd252. Two unassigned S3 rows allocated to node-runtime.
The analysis reads only the captured node. All addresses are ELF VAs.

## Evidence

* [Time lock monitor](../RE-012-node115-time-lock-monitor/README.md)
  describes the 32-byte field and flag stores before 0x5a36408.
  That site calls 0x50dee20. The wrapper chooses 0x51ae690 for
  JSON at 0x50defe8 and the 743-byte [0x51ae3a0, 0x51ae687)
  for MessagePack at 0x50def62. The latter passes +32 to the time
  formatter, then the base and lengths 32 and 66 to the hex encoder
  via 0x64e4d08 at 0x51ae4c7. The RELATIVE entry resolves to
  0x2eabb50. The flags at +44 and +45 take different paths. The
  first calls Marker::to_u8 at 0x51ae535 and the second calls
  serialize_bool at 0x51ae58a. This accounts for seen_time,
  binary_hash, socially_verified and quorum_verified in order.
* [Heartbeat configuration](../RE-001-node115-heartbeat-config/README.md)
  identifies heartbeat_jailing_config and the tracker source location.
  The path from 0x5a72115 through 0x57d1dc0 and 0x57d1e58 reaches
  0x50dd6e0. At 0x50dd822 this calls [0x5a72a20, 0x5a72c0e).
  The other arm at 0x50dd8a8 calls registered JSON writer 0x5a72c10.
  At 0x5a72a96 the byte at +8 feeds the dry_run marker via 0xc2
  and 0x57d0b20. The f64 at zero is loaded at 0x5a72b27 after the
  latency_ema_jail_threshold key, then passed to 0x4e380c0.

## Implementation and controls

[replies.rs](replies.rs) models the threshold with a newtype. The
plain f64 probe loaded the value before emitting the key and produced
506 bytes with the marker hint. Without the hint and with plain f64,
the time lock and heartbeat symbols measured 534 and 298 bytes,
with calls to write_marker. [build.sh](build.sh) adds #[inline] to
write_marker in a scratch copy of rmp 0.8.15. The arithmetic and
error handling are unchanged. This probes inlining and does not
establish source attributes, original type names or the target lock.
The additional ABCI metadata and JSON roots keep shared functions
available to ThinLTO. Neither gets credit here.

Two builds agree on all [unplaced bytes](objects.bin). The
[records](records.json) keep original compiler names, CFI, hashes,
call sites and RELA fields. During replay only name disambiguators
(Rust hash, anonymous data hash and LLVM suffix) are ignored because
the dependency path changes between scratch builds. No bytes are
ignored outside the four-byte fields. Every key and destination is
checked. Flipping bit zero in each byte and shortening each extent
by one rejects all 1,239 controls.

| Window | Bytes | Raw equal | RELA fields | Equal outside fields | CFI rows |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x51ae3a0 | 743 | 687 | 17 | 675 | 16 |
| 0x5a72a20 | 494 | 454 | 10 | 454 | 16 |

Both complete FDEs are relocation-qualified. Neither is raw equal.
Decoded CFI matches by relative PC, and neither has an LSDA.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0,
binutils 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
The locked RE-007 batch 4 harness supplies chrono 0.4.46,
serde 1.0.229, impl-serde 0.4.0 and rmp-serde 1.3.0.

```sh
p=research/work-items/RE-001-node115-runtime-config-rmp
python3 "$p"/replay.py --check work/config-a
python3 "$p"/replay.py --check work/config-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x51ae3a0 --stop-address=0x51ae687 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a72a20 --stop-address=0x5a72c0e artifacts/node/115/hl-node
```

Initial capture used --record then --register with separate build
directories. The replay extends the RE-001 SubDeployerAllow comparator.

## Limits

The local 337-byte collect_str agrees outside its relocation fields.
The local 242-byte serialize_bool has nine other differences at
+0x2a..+0x2f, +0x95, +0x98 and +0x99. It widens before the OR
and uses a dword growth-result comparison. The node widens after
the OR and tests a byte. All three call destinations agree with
the expected marker, grow and reserve addresses. No helper credit.
See [offline output](offline.log). Other helpers, nested data,
linked placement and encoded unwind identity remain open. No gate
change. Next compare the JSON time lock path's hash serializer
at 0x4e1c140 with the impl-serde probe.
