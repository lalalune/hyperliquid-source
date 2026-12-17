# RE-011 #3922 · Which pool gets an eth_call permit back after a reload?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source replay at `6c58b7f42af8bf038a5fba5b1dd00bfac389afc6`.
A successful limit change replaces the pool. On the uncontended normal
return below, the worker restores the original allocation even if the
current pool has since returned to the same numeric limit.

## Selection through acquisition

The [selector](../../RE-011-node115-evm-rpc-identity-batch-2/README.md)
compares clipped counts after a [successful reload](../../RE-011-node115-evm-rpc-identity-batch-2/limiter-reload/README.md).
The [rebuild](owner.log) reproduced the constructor and selector with
790/926 and 578/674 raw equal bytes. Only 34 and 24 four-byte relocation
fields were masked. Six corruption controls were rejected. The following
static excerpts have no masks. Addresses are ELF virtual addresses.

* [Acquisition](acquire.log) and [release](release.log) show the two
  equal-count branches at 0x175d315 and 0x175d383. On replacement the
  stores at 0x175d356 and 0x175d3c0 initialize the new object's +0x30
  word to twice the count. The slots at +0x68 and +0x78 hold the new
  pointers. The selected reference is retained at 0x175d3eb.
* The [routing trace](../../RE-011-evm-permit-routing-115/README.md)
  supplies the selector and lock edges. The gateway result at 0x2a04121
  travels through future +0x10, +0xa0 and stack +0x30, +0x90. The
  constructor at 0x2b13e50 copies the first 16 bytes from RCX to output
  +0x70. Two 0xc8-byte copies carry that pointer into the object at
  future +0x108 passed to 0x2b69af0.
* The [descriptor trace](descriptor.log) resolves initial state zero
  through 0x604b38 to 0x2b69b76. The poll saves the +0x70 pointer at
  +0x78 before adding 0x10 for the input at +0x80. Requested count is
  one and the queued byte is zero. Slot 0x64e7730 calls 0x5ce6940.
  Its load at 0x5ce69cc reads inner +0x20, hence allocation +0x30.
  At limit one this word holds 2. Its low bit is clear and subtracting
  2 does not borrow. Given cooperative budget and no intervening users,
  0x5ce6a13 exchanges two for zero. The unqueued path returns zero.

## Acquired pointer through normal completion

On success 0x2b69c63 reads the saved pointer. The result stores zero,
that pointer and count one. At 0x2a04390 the outer gate picks up the
pointer and count from stack +0xf0 and +0xf8. For a nonnull pointer
it writes tag 0x28 and those values at output +8 and +0x10.

The [worker trace](../README.md) follows this descriptor into the
eth_call task. [Replay](worker.log) verified 106 facts and rejected
94 corruptions. After the work call returns at 0x2b21817, the saved
pointer and count move through stack +0x420 and +0x428. On nonzero
count and uncontended lock, 0x2b21872 passes that pointer plus 0x10
in RDI and RDX with count in RSI.

For an empty waiter list, 0x5ce53cd branches to 0x5ce54a3. The
[restoration helper](../../RE-014-permit-followup-115/README.md)
doubles the count at 0x5ce54c0 and atomically adds it at R14+0x20.
R14 holds RDI, so the destination is the saved object's +0x30.
One permit adds two there. The worker drops its reference at 0x2b2187f.

## Regression, discrepancy and limits

`src/evm-rpc/tests/permit_refresh.rs` injects successful reloads into
`PermitPools` and attaches one synchronous counter per allocation.
It holds the first limit-1 permit, closes the intermediate limit-2
pool and acquires the new limit-1 permit. Completing the first request
must leave the latest pool exhausted across an equal-count reload.
Deliberately releasing to the latest pool makes the next check acquire
instead of pending. The [wrong-owner run](current-wrong-owner.log)
exited 101. The [crate suite](suite.log) passed 92 tests. These two
logs omit the absolute scratch prefix from the compiler warning.

The separate [probe](probe.rs) injects 2 to 2 and 2 to 1 into
`ExpensiveCallLimiter::refresh_limits`. Each admission check clones
the counter before asking the local handler. The [replies](replies.log)
reproduce all eight unchanged or idle controls and four discrepancies.
Both selectors retain pending or closed state after a changed limit.
The expected admission follows from fresh allocation under the assumptions
above. The closed state is synthetic. The HTTP responses are local model
output. Native wire errors and live closure reachability remain open.

`src/evm-rpc/src/handlers.rs` and `src/hl-node/src/http_server.rs` use
synchronous admission and release by selector alone. The only `refresh_limits` calls under `src/` are tests. The source
audit found no Cargo dependency on the standalone limiter. Resetting counters could let a late completion free a new permit.
The regression supplies the saved owner explicitly. It tests selection
and pool isolation and leaves production reload, worker integration,
contention and cancellation open. No captured program ran. No identity
credit or milestone changes.

Original observations at `1f7beab5301eaa5a825b8b93bb3ae68945436837`
(acquisition and local replies) and `7461a7d81f45215bbdebca5557d4c29dc5f6cc5e`
(release, [wrong owner](wrong-owner.log), [retained owner](retained.log)
and [original suite](original-suite.log)) are retained. Both original
static logs, both verifier outputs and the probe replies replayed exactly.

## Offline reproduction

Run in a disposable source copy with the added test and authenticated ELF,
using an empty `work/reload` directory. Capstone 5.0.7 and GNU readelf
2.47 were used. The mutation runs in a subshell which restores the test.

```bash
set -eo pipefail
p=research/work-items/RE-011-node115-eth-call-permit-lifetime/pool-refresh-3922
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
python3 -B "$p/../verify.py" | cmp "$p/worker.log" -
python3 -B research/work-items/RE-011-node115-evm-rpc-identity-batch-2/verify.py | cmp "$p/owner.log" -
sha256sum src/evm-rpc/{src/limiter.rs,src/permit_pools.rs,tests/permit_refresh.rs} | cmp <(sed -n '3,5p' "$p/release.log") -
readelf -rW artifacts/node/115/hl-node | grep -E '^0+(64df508|64e7730|64e22b0) ' | cmp <(sed -n '4,6p' "$p/acquire.log") -
python3 -B - "$p" <<'PY' | cmp "$p/descriptor.log" -
from pathlib import Path
from hashlib import sha256
import capstone, sys
sys.path.insert(0, 'tools')
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records
packet = Path(sys.argv[1])
data = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(data).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(digest, 'Capstone', capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
sections, header = unwind_index(data)
index = {(e['start'],e['fde']) for e in header}
bodies = {e['start']:e for e in eh_frame_records(data,sections)[1]}
def decode(lo,hi):
    e = bodies[lo]
    assert e['end'] == hi and (lo,e['fde']) in index
    return {i.address: f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
            for i in md.disasm(read_va(data,lo,hi-lo),lo)}
for name in ('acquire.log','release.log'):
    count = 0
    for line in (packet/name).read_text().splitlines():
        if line.startswith('indexed FDE'):
            insns = decode(*(int(x,16) for x in line.split()[2:]))
        elif line.startswith('0x'):
            assert insns[int(line.split()[0],16)] == line, line
            count += 1
    print(name, count, 'instruction rows matched')
for lo, spans in [
    (0x2a04070,[(0x2a04084,0x2a0408a),(0x2a04358,0x2a04379),
                (0x2a04390,0x2a043b1),(0x2a04463,0x2a044ff)]),
    (0x2b69af0,[(0x2b69b04,0x2b69b09),(0x2b69b5f,0x2b69b82),
                (0x2b69be4,0x2b69bea),(0x2b69c19,0x2b69c42),(0x2b69c63,0x2b69c84)]),
    (0x5ce6940,[(0x5ce6951,0x5ce695b),(0x5ce69bb,0x5ce69d1),(0x5ce69fb,0x5ce6a06),
                (0x5ce6a10,0x5ce6a1c),(0x5ce6a75,0x5ce6a80),(0x5ce6b67,0x5ce6b70),
                (0x5ce6b8a,0x5ce6b94),(0x5ce6ba2,0x5ce6bbf)])]:
    hi = bodies[lo]['end']
    print('indexed FDE',hex(lo),hex(hi))
    for addr, text in decode(lo,hi).items():
        if any(a <= addr < b for a,b in spans):
            print(text)
base = 0x604b38
entry = read_va(data,base,4)
assert base + int.from_bytes(entry, 'little', signed=True) == 0x2b69b76
print('initial poll table', hex(base), entry.hex(), '-> 0x2b69b76')
PY
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$PWD/work/reload"
m=src/evm-rpc/Cargo.toml
cargo +1.95.0 build -q --offline --locked --manifest-path "$m"
deps=work/reload/debug/deps
rustc +1.95.0 --edition=2021 "$p/probe.rs" --extern evm_rpc=work/reload/debug/libevm_rpc.rlib \
    --extern global_constants=$(echo "$deps"/libglobal_constants-*.rlib) \
    -L dependency="$deps" -o work/reload/probe
work/reload/probe | cmp "$p/replies.log" -
t=src/evm-rpc/tests/permit_refresh.rs
(
    cp "$t" work/retained.rs
    trap 'cp work/retained.rs "$t"' EXIT
    sed -i 's/first\.0\.lock()\.unwrap()\.release(Calls)/current.0.lock().unwrap().release(Calls)/' "$t"
    code=0
    cargo +1.95.0 test -q --offline --locked --manifest-path "$m" --test permit_refresh >work/mutant.log 2>&1 || code=$?
    test "$code" = 101
    grep -F 'left: Acquired' work/mutant.log
    grep -F 'right: Pending' work/mutant.log
)
cargo +1.95.0 test -q --offline --locked --manifest-path "$m" --test permit_refresh
cargo +1.95.0 test -q --offline --locked --manifest-path "$m"
```

For the caller audit, run in the source repository.

```bash
git grep -nE 'ExpensiveCallLimiter|\.refresh_limits\(|node115[-_]evm[-_]rpc[-_]expensive[-_]call[-_]limiter' \
    6c58b7f42af8bf038a5fba5b1dd00bfac389afc6 -- 'src/**/*.rs' 'src/**/Cargo.toml' ':!src/**/vendor/**'
```
