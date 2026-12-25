# RE-012 #11360 | What survives pending polls on the outbound peer path?

Transport and node runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ee8fcbc0d13b79e167250cdbd486263ea42784b7.

## Evidence

Change types: non-ui

Proof of change: rpc-connector-errno stopped at registration. Continue
with one synthetic registration. At 0x5ab3fd5 supply readiness byte 3
at result+9. The stream returns 3 via 0x5ab4232. The connector calls
0x5ce94c0 with connector+0xa20 and the same task. With AL=1 the result
becomes 4 at 0x5a670ae, taking the peer branch to 0x5a86a90.

On another poll from 0x5a856bf eight signed table entries route the
saved states back to readiness. In particular 0x93a028 selects
0x5ab3d38, loading the retained pointer at stream+0xb0. Descriptor 37
and deadline (36 or 91 seconds, 123 ns) survive. The readiness call
receives the new task. No repeat socket, connect or registration call
on these paths. For binary FS bytes +44 and +45 (hex offsets), the
timer's first argument is zero only for (1,0) on resumed pending polls.

After the last pending poll supply readiness byte 0. At 0x5ab4026
getsockopt receives (37,1,4) with length 4, consistent with Linux
SOL_SOCKET / SO_ERROR. On successful import return a zero option
reaches 0x5ab403b. Both 111 and 115 take 0x5ab407a with the packed
error. The special handling of 115 at connect does not recur here.

Test results: [offline.log](offline.log) records 144/144 Rust matches.
Exempting 115 breaks 48, keeping the original simulated task breaks
144 and forcing the timer flag high breaks 24.

Runtime logs: [frames.log](frames.log) lists state, connect return
(-1 with errno 115 or success), pending count, resumed FS bytes,
option value, comma-separated poll history, last task, deadline seconds,
four option arguments including length, stop and RBP. Each history
entry concatenates fd, timer flag, caller result, stream bytes at
+bc/c0/60/e8 and connector bytes at +c0e/f92/f98/1d (hex offsets).
[native.txt](native.txt) records ELF VA table slots, bytes and targets,
half-open FDE hashes and instructions including substitutions and stops.

## Reproduce

From Linux x86-64 repository root with versions in offline.log

~~~sh
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-connector-repoll
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

Static x86_115 with inherited errno setup. Registration returns words
(0,0x1234,0x5678). First FS pair (1,1), initialized TLS throughout.
Inject task tokens 0x7010 onward at caller stack+0 on successive
reentries. Scheduler, readiness, timer and option results are scripted.
Standalone Rust oracle, no Cargo dependencies, live sockets, captured
execution, code equality, masks, registry or gate claim. Next trace
a false timer return through cancellation and peer selection.
