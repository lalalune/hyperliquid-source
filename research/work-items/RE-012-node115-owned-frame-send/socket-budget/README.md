# RE-012 #3911 | When does a send retry spend the last unit?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9f04f94a6b235cf177dbf227d7c86a368664c267. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/socket.rs. Lock unchanged.
Prior static references RE-012-send-readiness-state-115 and
RE-012-readiness-admission-budget-115. No copied implementation.

## Reproduce

Run at root on Linux with Python 3, Capstone, GNU readelf and Rust 1.95.0.
Versions and digests in static.log and tests.log. Synthetic inputs only.

```sh
p=research/work-items/RE-012-node115-owned-frame-send/socket-budget
bash "$p/../timer-budget/run.sh" >/tmp/sbud 2>&1
sed -e "s|$PWD|<repo>|g" -e 's/ *$//' /tmp/sbud >"$p/tests.log"
python3 -B "$p/socket.py" >"$p/static.log"
make verify catalogue-check
```

## Evidence

static.log gives four FDE hashes, ELF VA instructions (text VA minus
4096), relative and symbol bindings and signed jump tables at file
offsets equal to rodata VAs. The 0x5ab67ec call reaches 0x5cdfc90.
Both readiness sites resolve to 0x5cf22f0. At 0x5cf2372 exhausted
admission requests wake without entering 0x5cfd010. Pending and shutdown
refund the provisional debit. Only a usable event commits it, before
the send at 0x5cdfd3e. Linux errno tag 2 selects 0x5cdf1ca. Among 1..122
only 11 reaches 0x5cdf243 and passes 0x5cdfd63. 123 tests the default.

Both this retry and a positive short send check generation at bits
16..23 before clearing. The CAS uses the low 32-bit result, including
loss of high bits. Retry returns through 0x5cdfd08. Short success
advances the caller through 0x5ab6837. With one initial unit each
continuation now yields at readiness and can register a timer under
the temporary override. A new chunk samples again and can yield twice.

## Results and limitations

Before, host WouldBlock went directly to expiry. before.log shows the
missing adapter with cargo test --test socket. Now 21 tests per profile
plus strict Clippy and previous allocator replays pass. 144/144 send
rows (result or negative errno, generation, bits, final word, route,
wake and registration counts) and 246/246 errno rows agree. Routes are
0 complete, 1 pending, 2 zero write or negative errno. Two generation
branch inversions and six immediate changes reduced agreement.
make verify passed. catalogue.log records stale shared components.json.

Assumes valid fd, stable state pointer and live TLS. WriteReadiness
abstracts the lower poll. Shutdown error, SeqCst ordering and send
callback are host choices. No native syscall, flags enforcement, opaque
retry cleanup, forced CAS contention, layout, codegen, masks or gate
claim. Next resolve lower writable-event selection at 0x5cfd010.
