# RE-009 #11359 · Which restart tracker remains to drop?

ABCI storage, Linux x86-64 #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base f6d15e32c8453b0f93f509ba661d14196a33e33f.

## Evidence

restart-unwind-graph compared table contents. Here each nonzero pad
is followed through the instructions. The FDEs at ELF VAs 0x18802e0
and 0x4854da0 are each 3451 bytes. Offsets below are decimal relative
to either entry. Field names follow RE-009-abci-tracker-drop.
The calls for +0x2278 and +0x2330 bind to 0x187a800 and 0x1880160
in the first owner, 0x484f530 and 0x4854c20 in the second.
Each normal call and its cleanup peer use the same RBP displacement
and destination within their owner.

| Call offset | Pad | Tracker calls before resume |
|---|---|---|
|2237|2805|3389 then 3401|
|2249|2797|3401|
|2261|2789|none|
|2273|2781|none|
|2305|2544|none|

A failure at the first tracker therefore skips its own second drop
and enters the remaining tracker. The second tracker goes directly
to the +0x1de8 cleanup. Both cleanup calls themselves fall inside
[3090,3437) with action 1 and pad 3445 through slot 0x64df4c0.
The log checks its RELATIVE addend and the resume PLT relocation.

## Implementation and comparison

For all 44 entries per owner, associate calls by return address minus
one. Six have no pad. For each other entry traverse both conditional
successors from the pad. Assume ordinary calls return and stop at the
resume or panic call. Require every reachable tracker call to disconnect
all exits when removed and exclude repetition by checking its successors.
For both calls, removal of the first must also disconnect the second.
Compare relative reachable call sets and exits for every paired row.
offline.log retains raw site calls, instructions for the tail and pads,
and the resulting sets. An initial whole-body traversal encountered an
indirect jump. The checked graph starts at offset 2544, the minimum pad,
and all its nonterminal successors remain inside that suffix.

30 rows require both, one only the second, three neither before resume.
Four action-1 rows end at the panic slot. Redirecting the jump at 2800
to the valid next cleanup block skips the second tracker and fails the
suffix test independently for both owners.

## Reproduce

Repository root with make fde-index populated, Python 3.12.3,
Capstone 5.0.7 and GNU readelf 2.42. Static parsing only.

~~~sh
b=research/work-items/RE-009-node115-i11359-a/restart-cleanup-routes
python3 -B "$b/routes.py" >work/i11359routes2
cmp work/i11359routes2 "$b/offline.log"
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Results and limitations

No instruction masks, compiled comparison, registration or gate.
These are finite CFG paths given a pad, without evidence that the
protected calls throw or that any branch is feasible at runtime.
No certificate checks or recorded checkpoint replay. Next resolve
the +0x2758 indirect drop at 2305 against its pad's release arguments.
