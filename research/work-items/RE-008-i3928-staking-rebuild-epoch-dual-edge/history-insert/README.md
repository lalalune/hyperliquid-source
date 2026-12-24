# RE-008 #3928 Snapshot history representation on insert

Staking, Linux x86-64 #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 22ab735b520da926c0c975091183863ec088e6a2. MIT Rust experiment
within the active-round-pair build. Existing dependency licenses apply.

## Evidence

Change types: non-ui

Proof of change: the paired writer's old 557-byte generic contract
preserved the incoming representation unconditionally. Replace just
its insert method with insert.rs during the probe build. The original
fails the empty tree case. The new writer preserves all older values
except the replaced key and chooses the observed storage on 1,990
synthetic histories, including wrapped rings and keys between rows.
Each case also replaces the inserted key and checks the returned value.

ELF VAs. The call at 0x36cae11 reaches the full FDE
[0x3cdad90,0x3cdb29e). At 0x3cdadbf NEG overflow identifies the
high-bit-only tree tag. Below 32 rows it takes the tree, calls
0x3ddb0e0 and installs a head-zero ring before searching. The call
at 0x3cdae9a uses the same 0x4551810 as the signer. At 0x3cdae9f
a nonzero search discriminant AND unsigned length >=64 selects
conversion through 0x3880bd0. Otherwise a miss calls 0x454aea0 and
a hit indexes 56-byte rows at +8. Both representations exchange
48 bytes at 0x3cdb0e7. Tree vacancy calls 0x3705ca0. Map names,
Rust types and conversion APIs are inferred from these effects.

Test results: from repository root with Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 and the sibling locked offline allocator build

~~~bash
d=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$d/signer-error-dispatch/prepare.sh"
p=$d/history-insert
python3 -B "$p/check.py" >work/i3928/inslog
cmp "$p/offline.log" work/i3928/inslog
sha256sum -c "$p/MANIFEST.sha256"
~~~

Runtime logs: offline.log records source hashes, flags, complete object
and target hex, relocations, FDEs and failures at tree 32, ring 64
miss and ring 64 hit for three source mutations. Synthetic Rust only.
The prior comparison also rejects field shifts, truncation and bit flips.
Two fresh inserts agree. The four existing caller/reader windows retain
3121/3238 raw and 3238/3238 after placement with no masks.
The insert is an extent mismatch, 1498 vs 1294, no aligned credit.
No new registration or gate requested. Exceptional paths, conversion
helper identity, original enum layout and integration remain open.
Next compare both ownership cleanup calls in this exact writer archive.
