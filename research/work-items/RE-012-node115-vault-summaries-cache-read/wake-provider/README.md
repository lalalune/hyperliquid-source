# RE-012 #3921 | How do vault wake reads acquire and validate time?

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base ee25707c2ed283b3e1d045692fa0d934ae84e8aa.
Only this packet changes. The wake-clock replay supplied the result
at both direct calls. This replay interprets the wrapper itself, including
its two distinct error argument constructions.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3,
GNU readelf 2.42 and rustc 1.95.0 (59807616e) run

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/wake-provider
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Parent chain builds the locked selector twice offline in release mode
and wake_clock.rs with checked overflow at opt levels 0 and 3.
Only reconstructed sources run natively. No host clock or errno read
supplies a fixture. The wrapper is enabled just for the wake call.
An initial attempt left it enabled after RET and the interpreter halted
at a later unrelated clock import. Other clock sites retain parent stubs.

## Evidence

- Change types: non-ui
- Runtime logs: offline.log contains ELF VA ranges and FDE body hashes,
  relocation records, literals, three instruction byte and successor
  traces, error call bytes and arguments, then selected index, vector
  number, (reading and seed, expected Rust fields or error, errno)
  and observed exit. Synthetic inputs only.
- Proof of change: from the payload read at 0x2a4ab18 through the wake
  helper, both 0x5bb22e5 and 0x5bb228b enter [0x5c842e0,0x5c843a9).
  Call 0x5c842ed uses GLOB_DAT 0x64e1248 with clock ID 1 and buffer at
  pre-call RSP minus 48. The success edge reads two qwords and returns
  seconds in RAX and nanos in RDX. The unsigned 64-bit check at
  0x5c842fc rejects one billion, minus one and 2^32. This edge supplies
  0x64c3350 (relative pointer to invalid timestamp) and time.rs 103:58.
  EAX equal to -1 instead reads a dword through the errno import and
  forms (errno << 32) | 2 with time.rs 101:68. Both reach relative
  slot 0x64df6a0 targeting 0x1680c30 with the same unwrap message,
  length 43, RCX 0x64c3270 and both locks still held. The panic role
  is inferred from these arguments. Neither edge is treated as a response.
- Test results: 34/34 paths per build across tail and non-tail lists.
  Each has eleven checked response returns, one deadline overflow,
  three invalid nanos and two errno payloads. Five corruptions rejected
  cover import displacement, nanosecond comparison, stack field,
  errno tag and error argument address.

Static paths only. The syscall and atomic assumptions of wake-first-match
remain. No panic body, unwinding, real concurrency, compiled identity,
masks, registry submission or gate. Next resolve the contended release
through 0x64ec150 before the wake syscall.
