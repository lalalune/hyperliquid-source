# RE-012 #11360 | Peer refresh timer suspension and re-entry

Linux x86-64 node #115, network transport
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 99440cf3c33a4453c5ff175fb9ece4c4a5a2e760.

## Evidence

Change types: non-ui

Proof of change: rpc-peer-deadline stopped at 0x5a2f8f6. Continue
the same machine through the 112-byte copy to parent+0x2c8.
The call at 0x5a2f980 resolves to 0x5cf2d30. With initialized TLS
and budget word 1 (interpreted as enabled with zero remaining),
0x5cf2d99 branches to 0x5cf2ef4 before registration. The callback
gets the context's first pointer and 0x64c6648. AL returns 1.

The child saves 3 at +0x338. The enclosing states at +0x340,
+0x2a8, +0x1250 and +0x1a5 become 3,5,3,3. Seed the caller's
two spill pointers at RSP+8 and +32 as independently reproduced
on re-entry at 0x5a8282c and 0x5a8283d. Stop before parent ret,
then enter 0x5a82670 on that stack with a distinct context.
All five signed jump tables lead back to the poll with identical
timer bytes and the new context. No clock read or deadline rebuild.

Test results and runtime logs: [offline](offline.log), [36/36
cases](frames.log), [ELF VA slots, indexed words, half-open FDE
hashes and instructions](native.txt). Replacing inner 3 with 1 or
2 diverts to 0x5a2f9e8 or 0x5a2f9db before polling.

## Reproduce

Linux, repository root, Python 3.12.3, Capstone 5.0.7.

~~~sh
set -eo pipefail
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-peer-suspend
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

## Limits

Inherits prior fixture assumptions. Three FS loads at 0x5cf2d4b,
0x5cf2d57 and 0x5cf2d85 are modeled explicitly. Callback returns
normally. No scheduler, captured execution, compiled comparison,
masks, registry or gate. Next trace registration with available
budget and distinguish a scheduled timer from a completed one.
