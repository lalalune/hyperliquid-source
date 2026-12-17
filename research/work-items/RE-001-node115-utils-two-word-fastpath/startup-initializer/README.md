# RE-001 #3929 — shared startup callback versus TCP PROGRAM

Node-runtime and net-utils, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d0664386a406af40539168add221e4cfddb713f2. MIT analysis.

## Reproduce

Change types: non-ui

Test results: Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42, rustc
1.95.0, ThinLTO -O overflow checks on. From repository root use
the adjacent locked offline clap builds for tikv-jemallocator 0.6.0.

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/startup-initializer
bash "$q/../argv-parser/build.sh"
python3 -B "$q/check.py" >work/init.log && cmp work/init.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) includes the actual extracted
input, ELF FDE hashes, compiler and linked hex and both call offsets.
No generated or captured executable ran in this comparison.

## Evidence

Proof of change: [startup-label](../startup-label/) stopped at 437
versus 331 bytes. The callback pointer at 0x64f0190 leads to the FDE
0x15689d0..0x1568b1b. Rebuild the PROGRAM definition verbatim from
src/net-utils/src/tcp/asynchronous.rs in two temporary crates.
Retaining the io::Error destructor address permits out-of-line drop.
The output is 331 bytes in both builds. ELF text offsets equal VA
minus 4096. Resolve ten PC-relative fields using S+A-P. Five calls
change position. The two free calls separately release the path on
ordinary and exceptional exits. Only a Normal final component (9)
reaches UTF-8 validation. The result owns a copy of the valid leaf,
or the empty triple (0,1,0) on failure. Direct current_exe failure
drops the error before writing that triple.

## Implementation and comparison

Compare both successors recursively from entry and cleanup +301.
Follow unconditional jumps, compare each call encoding and destination,
and require equal bytes for the remaining nonbranch instructions except
the tag test. The helper at 0x16815e0 writes a full zero or one word
at 0x16817ce. Therefore compiler dword == 1 and target byte == 0 have
opposite truth values for valid results. Reverse successors there and
at the signed allocation guard JS versus JNS. The registry names the
equivalent mutable UTF-8 implementation. Corrupting each call field,
either reversed branch or the tag immediate fails independently.

## Results and limitations

94/94 instructions visited on each side and 10/10 call roles paired.
186/331 raw bytes before placement, 205/331 after, zero masks.
No registration or gate. Assumes valid helper results and ordinary
ABI contracts. Cleanup root checked separately, LSDA reachability and
transitive helper equivalence unresolved. Next trace successful
command log sites through the shared label and limited writer.
