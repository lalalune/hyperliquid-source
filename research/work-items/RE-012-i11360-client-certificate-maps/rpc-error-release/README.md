# RE-012 #11360 | B2 frame lifetime across RPC failures

Transport and node runtime, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 401d32d0a4cd2e5df63d457a4603247ba07e075f.

## Evidence

Change types: non-ui

Proof of change: rpc-frame-slice and rpc-lz4-length stopped at 0x5a6b8ba.
[Native bytes](native.txt) show the continuation through 0x5a6b9af
(inclusive call site, stopped before dispatch). Headers give half-open
ELF VA FDEs and body hashes. The tag-5 branch moves 32 bytes to stack
+0x7f0, calls 0x5ab5b50, saves its result in R14 and tests R15.
The nonzero arm calls through 0x64df4a0 to 0x635de30 with frame pointer,
capacity and zero. Both arms set the byte at saved R12 to one before
forwarding the wrapped value to the outer format descriptor. Meaning
of the byte outside this path remains open.

Test results: [offline.log](offline.log) indexes prior TSV data rows
from one, excluding the trailing eight-byte frame. All 36 nonempty
frames released once at 0x5a6b936. Substituting length at that call
tripped the modeled owner check in all 20 spare-capacity cases.
A five-zero-byte empty frame returned (0,1,0), gave short:1 and
skipped release. All 37 reached the outer request error call.

Runtime logs: Offline interpretation only. Start at 0x5a6b791 with
successful poll output, rebased nonempty pointer, selector zero and
20,000,000 limit. Preserve prior native.py boundaries including the
block drop hook. Its 872-byte ledger residual on 36 inputs reflects
a counted callback, with actual release covered separately in
attachment-unwind. No leak inference. Stub 0x141e3a0 and 0x4ece230,
checking arguments and propagating an opaque token. No string content,
unwind, success case, socket or captured execution claim.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, repository root.

```sh
set -e
p=research/work-items/RE-012-i11360-client-certificate-maps/rpc-error-release
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work/i11360
python3 -B "$p/release.py" >work/i11360/rows 2>work/i11360/native
diff -u "$p/offline.log" work/i11360/rows
diff -u "$p/native.txt" work/i11360/native
```

No Rust change, compiled comparison, mask, registry or gate.
Next resolve the nested formatter for integer errors.
