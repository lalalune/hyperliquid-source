# RE-001 #3929 — identify the missing spawn write-result destructor

Foundation rust-std dependency, Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision a3af548d81c615cadb4af87a9acc7347c47d1c28. MIT analysis,
Rust Project compiler output MIT OR Apache-2.0.

## Evidence

Change types: non-ui

Test results: from root with Python 3.12, GNU binutils 2.42, rustc 1.95.0,
the sibling Cargo.lock and cached dependencies, run

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/spawn-write-result
bash "$q/../spawn-signal-exec/build.sh"
python3 "$q/check.py" >work/result.log && cmp work/result.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) records two release ThinLTO
object comparisons, readelf -wf bounds, symbol and raw hex. Static only.
The sibling reader uses the registry at b9be388e57f2f865838ba58986b07052ed1eafab.
Text file offsets equal ELF VA minus 4096.

Proof of change: unregistered at the working revision. At 0x5c86bc2
spawn calls the exact Socket::write peer, stores RAX and RDX in adjacent
words at RBP-0x330, branches away on nonzero RAX and passes that same
address at 0x5c86be1. The destination checks byte zero, returns on zero
and otherwise tail jumps with the address advanced by eight to the
independently registered io::Error destructor. Thus the observed zero
path skips nested cleanup. The compiler's spawn relocation to
drop_in_place<Result<usize,io::Error>> supports the type attribution.
The 10681-byte probe parent differs in extent and is excluded.

## Controller handoff

Add rust-std window [0x5c731e0,0x5c731ef) from the linked hex and SHA
in the log. Raw 13/15 becomes 15/15 without masks after applying the
single PLT32 at +10 using S-4-P. A shifted peer, inverted branch and
short body all fail. No runtime or gate claim. Next compare the parent
against the original sv1 compilation.
