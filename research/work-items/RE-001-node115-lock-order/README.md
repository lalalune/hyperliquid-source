# RE-001 / RE-002 • Lock acquisition order

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses before load bias. Starting at
`59aa0eb58e3f95072eefc2a83963c253b4312705`, the [registry destructor](../RE-001-node115-lock-registry/README.md)
established a pair of 32-byte keys and a 48-byte value. What writes that
value and which observation produces a conflict?

## Observations

* In the FDE at `0x154b3b0`, RSI and RDX each address 56 bytes. The two
  32-byte prefixes go to stack offsets `0x90,0xb0` and in reverse order to
  `0xd0,0xf0`. The lock word at `0x64f0160` is shared with the destructor.
  The read path adds 16 at `0x154b476`. The call at `0x154b49e` hashes
  the forward pair. The probe multiplies by 112 at `0x154b570` and checks
  token, line, length and file contents twice, including byte comparisons
  at `0x154b599` and `0x154b5ca`. Equality at `0x154b5d2` leads to reader
  release at `0x154b824` and a zero first word in the result at `0x154bdb9`.
* On a miss the decrement at `0x154b633` precedes exclusive acquisition
  with 8 at `0x154b65f`. The call at `0x154b68b` hashes the reverse pair.
  Equality at `0x154b7c8` selects the last 48 bytes of the matched bucket.
  At `0x154b845..0x154b92a` the reverse key, stored value and both current
  inputs occupy 64 + 48 + 56 + 56 bytes in that order. The copy is 224 bytes.
* Otherwise `0x154ba32..0x154ba89` copies and hashes the forward pair again.
  Equality at `0x154bbde` jumps over the stores. On vacancy, the capacity
  check at `0x154bc37` can reach reserve through slot `0x64e1070`.
  The two 24-byte suffixes from input offset 32 go to `rsp+0x200` and
  `rsp+0x218`. After the two keys, three 16-byte stores at `0x154bd8e`,
  `0x154bd94` and `0x154bd9a` complete the bucket. The count increases at
  `0x154bda0`.
* Both hash calls in reserve use the same helper. The exception table at
  `0x17a01c` routes the call at `0x155a674` to the cleanup at `0x155ab7b`,
  which calls `0x154efa0`. The call at `0x155a83d` goes through a different
  landing pad to the [previously measured guard](../RE-002-node115-lock-rehash/README.md).
* Each of the four collectors calls through `0x64e0f20` twice in its code,
  once in the search for the first result and once in the remaining loop.
  For example `0x153fcb9` advances 56 bytes, `0x153fcf5` calls the observer
  and `0x153fcfb` tests its first word. A hit allocates 896 bytes for four
  results. `0x153fd9d` observes further pairs, with 224-byte copies and
  capacity growth via `0x14cac50`. The other copies call different instances
  of the same reserve specialization.

## Interpretation and implementation

The two suffixes form the first acquisition witness. The forward read is
a fast path. Once the writer enters, a reverse edge wins and a competing
forward insertion survives. [order.rs](../../../src/node115-base/src/lock_id/order.rs)
takes guard factories for one table. The [tests](../../../src/node115-base/tests/lock_order.rs)
insert either or both directions during the unlocked interval, check
first-witness preservation, identity and site differences, self edges,
removal and result order across growth. These tests model the observer alone.
Whether the acquisition wrapper filters self edges before this call is open.

The type names are inferred. The default diagnostic keeps the named lock
representation. [edge.rs](edge.rs) supplies the native key, parking_lot 0.12.3,
rustc-hash 2.1.0 and tikv-jemallocator 0.6.0 through the existing
[locked dependencies](../RE-001-node115-lock-name/Cargo.lock).
[collect.rs](collect.rs) calls the new implementation across a crate boundary.
This is independently written MIT Rust with the existing upstream licenses.

## Static comparison

Run from the repository root on Linux x86-64 with the offline Cargo cache.
The rebuild uses rustc 1.95.0, PIC, opt-level 3, ThinLTO, 16 codegen units
and overflow checks off. [Replay output](replay.txt) includes the compiler
revision and Capstone version. The captured node is never executed.

```sh
p=research/work-items/RE-001-node115-lock-order
python3 -B "$p/rebuild.py" work/registry-id/rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)" cargo +1.95.0 test --release --offline --locked --manifest-path src/node115-base/Cargo.toml --target-dir work/identity-rust-tests
```

| Function | Start | Raw equal | Four-byte RELA fields |
| --- | --- | ---: | ---: |
| Pair hash | `0x15c07e0` | 679/679 | 0 |
| Temporary table cleanup | `0x154efa0` | 77/81 | 1 |
| Conflict collection | `0x153fc80` | 489/525 | 9 |
| Conflict collection | `0x2343b10` | 489/525 | 9 |
| Conflict collection | `0x477d230` | 491/525 | 9 |
| Conflict collection | `0x5b6f7f0` | 497/525 | 9 |

The [compiler bytes](bodies.bin) repeat the same collector symbol at four
distinct FDEs. [comparison.json](comparison.json) records raw differences,
the only masks (GOTPCREL and PLT32, addend -4), destinations, CFI and CIEs.
The collectors also match the 28-byte exception tables and resolve the
personality pointer. A redirected observer passes the masked comparison
and fails destination validation. A 48-byte stride fails code comparison.
All 2,860 bytes are dependency specializations, 2,722 raw equal. No prior
reserve body is counted again.

The single-codegen-unit [hash](single-hash.bin) differs in 27 bytes at
equal length. The [observer](observe.bin) is 1,939 versus 2,818 bytes and
[reserve](reserve.bin) is 1,894 versus 1,915. Those comparisons are excluded.
Next compare the separately emitted contains-key and entry probes with
the inline loops in the observer. Transitive callees, caller coverage,
runtime schedules, complete data identity and the final linked image remain
open. No component gate changes.
