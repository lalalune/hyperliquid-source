#!/usr/bin/env python3
"""MIT. Static #115 lazy clock ownership checks; never executes captured code."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import load_image
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Observed complete unwind ranges, not inferred from adjacency.
FDE = {0x1547310:0x15474c1, 0x1543fb0:0x1543ffc,
       0x154d1c0:0x154d20c, 0x1567a40:0x1567a46,
       0x150ad00:0x150b305, 0x150b310:0x150baaf,
       0x5c87d50:0x5c87f6c}
RELS = {0x64f00f0:0x1567a40, 0x64e0990:0x1629690,
        0x63fdb28:0x154d1c0, 0x63fdb30:0x1543fb0,
        0x64df9f0:0x5c87d50, 0x64e0b50:0x1547310,
        0x64e0f70:0x15ed960, 0x64e0f78:0x162a9a0,
        0x64e0aa0:0x16290d0}
# Exact short anchors bind dataflow, control flow and callback selection.
ANCHORS = {
  0x150ad25:'8b05d553fe0485c00f85c6000000',
  0x150adf9:'488d05f052fe044889442410488d4424104889442430',
  0x150ae0f:'488d05ea52fe04488d0df32cef044c8d05ac2cef04488d54243089fb4889c7be01000000ff15b74bfd04',
  0x1547318:'488d7c2424ff156d96f904',
  0x1547323:'8b05d78dfa0485c00f8553010000',
  0x1547331:'8b05c18dfa0489442418488b05ae8dfa044889442410',
  0x1547347:'f20f1005a924f1feff151b9cf904',
  0x1547484:'488d05658cfa044889442410488d44241048890424',
  0x1547499:'488d3d608cfa04488d0d6966eb044c8d052266eb044889e2be01000000ff153485f904e970feffff',
  0x5c87d61:'48894db0488955b8',
  0x5c87e28:'83f9020f94c2c745c0000000008855c4488d75c0488b7db8488b45b0ff5020',
  0x5c87e47:'8b45c08703',
  0x1543fb5:'488b07488b1848c700000000004885db7422807e04017429488d7c2404ff138b44240c894308488b442404488903',
  0x154d1c5:'488b07488b1848c700000000004885db7422807e04017429488d7c2404ff138b44240c894308488b442404488903',
  0x1567a40:'ff254a8ff704',
  0x150b400:'84db741a4889d34989f4ff154057fd044c89e64889da84c00f85fd040000',
  0x1547433:'8b4424243b030f9cc07429eb3b',
  0x1547467:'8b02394424280f92c075098b013944242c0f92c0',
}
SLICES = [(0x1547310,0x15474c1),(0x1543fb0,0x1543ffc),
          (0x154d1c0,0x154d20c),(0x1567a40,0x1567a46),
          (0x150ad25,0x150ad51),(0x150adf9,0x150ae40),
          (0x150b400,0x150b41e),(0x150b91b,0x150b92d),
          (0x5c87d61,0x5c87d69),(0x5c87e28,0x5c87e4c)]

EXPECTED_README_MD_EXACT = ['# RE-001 #3906: clock thunk ownership through a lazy timestamp', '', 'Component: foundation. Target: Linux x86-64 hl-node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Initial inspected baseline: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.', 'Precommit main checked: `55f8b548f8d71afa0c7d58ad8c2fdf5098bb1cd9`;', 'no intervening changes to the relevant foundation/clock/time evidence or', 'the three imported ELF reader modules.', 'Static observations and explicitly labelled interpretations; no captured execution.', '', '## Missing proof resolved', '', 'The [UTC packet](../RE-001-node115-foundation-utc-time/README.md) left ownership', 'of the six-byte clock thunk `0x1567a40` unresolved. Its incoming RELATIVE slot', '`0x64f00f0` is the **initial contents of a lazy value**, not a permanent GOT', 'clock function pointer. This packet connects both force sites, the selected', 'indirect callback, its clock call, the overwrite, and the later consumer.', 'The [configuration packet](../RE-001-node115-crit-msg-state-configure/README.md)', 'covered the enclosing configuration body but did not resolve this clock chain.', 'The seed catalogue contains no inferred address seeds. Searches of existing', 'packet READMEs and the byte-window registry found no prior treatment of', '`0x1547310`, `0x1543fb0`, or `0x154d1c0`. Older UTC comparisons are context,', 'not new identity credit.', '', '## Observations', '', 'All addresses below are ELF VAs; exclusive ends and file offsets are in', '[observations.json](observations.json). [Selected original instructions](selected-disassembly.txt)', 'include the entire predicate and both callbacks, plus compact caller/Once slices.', 'Seven actual `.eh_frame` ranges are checked and decoded from their starts.', 'Large enclosing functions are context, not seven newly reconstructed functions.', '', '1. Initially `.rela.dyn` relocates `0x64f00f0` to `0x1567a40`. The dword at', '   `0x64f0100` is 3; the remaining union bytes are zero. Configuration', '   `0x150ad00` tests this dword **before chain dispatch**, including the branch', '   later identified as Local. Nonzero enters `0x150adf9`, which passes a', '   pointer-to-pointer context for `0x64f00f0`, the state address `0x64f0100`,', '   `esi=1`, and table `0x63fdb10` to slot `0x64df9f0 -> 0x5c87d50`.', '2. The predicate `0x1547310..0x15474c1` first reads a fresh UTC timestamp via', '   `0x64e0990 -> 0x1629690`, then tests the same lazy state. Its slow path at', '   `0x1547484` constructs the equivalent context/table and forces it. The', '   return edge `0x15474bc -> 0x1547331` then loads 8+4 bytes from the lazy', '   value. These are timestamp data, not an indirect function call.', '3. The Once helper saves context RDX and table RCX. At `0x5c87e44` it calls', '   **table +0x20**, relocated at `0x63fdb30` to `0x1543fb0`. The adjacent', '   +0x18 entry points to `0x154d1c0`, a separate same-shaped callback; choosing', '   that entry merely because it is the first method pointer would be wrong.', '   The actual method loads the context pointer, consumes its local Option', '   (writes zero through that local pointer), rejects a null context, and', '   rejects the poisoned-state byte `[rsi+4] == 1` before calling `[rbx]`.', '4. With RBX bound to `0x64f00f0`, `call [rbx]` at `0x1543fd2` reaches', '   `0x1567a40`; its tail jump reaches the existing UTC implementation.', "   On normal return, the callback writes the result's last dword at `+8`,", '   then its first qword at `+0`, **overwriting the initializer pointer**.', '   The Once caller publishes its result state using `xchg [rbx],eax` at', '   `0x5c87e4a`. This is the missing indirect clock caller, conditional on this', '   initialization context, not a universal target for every `call [rbx]`.', '5. The predicate loads binary64 **180.0** at `0x4597f8`, converts it through', '   `0x15ed960`, and uses the established time-add/date-add slots', '   `0x162a9a0` and `0x16290d0`. Its successful comparison is lexicographic:', '   signed date, then unsigned seconds and nanoseconds. Equal tuples return', '   false; smaller current time returns true. Invalid date/addition paths', '   instead compare against the tuple addressed at `0x4679d0`.', '6. Slot `0x64e0b50` refers to this predicate. Its only observed RIP-relative', '   call is `0x150b40a` in critical-message body `0x150b310..0x150baaf`.', '   BL zero bypasses it; otherwise a true result branches to the common', "   return at `0x150b91b`. The predicate therefore suppresses this caller's", '   remaining work on that path.', '', 'Interpretation: this is a lazily captured startup timestamp used for a', "180-second grace predicate. The thunk's use is owned by this foundation", 'critical-message initialization/guard path. Exact original symbol/type names', 'are not recovered. The observed force-before-chain-dispatch ordering means', '“Local skips later configuration” does not imply “Local skips clock initialization.”', 'A fresh clock read precedes a possible first initialization in the predicate;', 'there is no assumption that those two readings are equal or monotonic.', '', '## Reproduce and controls', '', 'From the repository root, with Python 3.12.3, Capstone 5.0.7 and GNU binutils', '2.42 (versions recorded with the original observations):', '', '```sh', 'p=research/work-items/RE-001-i3906-foundation-ownership-lazy-clock', 'python3 "$p/check.py" --census', 'python3 "$p/check.py"', '(cd "$p" && sha256sum -c MANIFEST.sha256)', '```', '', '`--census` streams a complete GNU `.text` disassembly and checks the saved', 'RIP-relative references to the lazy union/state, callback table, and predicate', 'slot. It also checks direct call/jump references to the two callbacks, thunk,', 'and predicate. It does not recover arbitrary register-derived references.', 'The shorter replay rechecks authenticated input, FDEs, all body hashes, 18', 'instruction/dataflow anchors, relocation bindings, initial state, vtable', 'header, 180.0, and the Once location (`library/std/src/sync/once.rs:219:20`).', 'All exported slices start/end on Capstone instruction boundaries.', '', 'The 420 controls reject every one-bit change at each anchor byte below the', 'whole-image/body hash guards, interior starts and extended ends for every', 'recorded FDE, and substitution of the adjacent vtable method. This is evidence', 'integrity checking, not behavioral differential execution. The strict-equality', 'boundary is established by the actual `setl`/`setb` chain; error/null/poison', 'branches are retained in the complete callback exports.', '', '## Verification and remaining gaps', '', '[validation.txt](validation.txt) preserves exact checks and results. `make doctor', 'verify` and `make reproduce` passed. No build was required. Source, registries,', 'prior packets, and gates are unchanged. Full-suite/catalogue coordination', 'remains with the coordinator.', '', 'No Rust implementation, byte-equivalent reconstruction, full ownership census,', 'clock implementation identity, or full-component gate is claimed. No operand', 'normalization is used. Unwind information establishes ranges, not source names.', "The time-add helpers' implementations and exceptional calendar fallback are", 'boundaries here; the established slot identities do not re-prove their behavior.', 'Clock failures, contention/unwinding, and arbitrary indirect callers remain open.', 'Next question: independently reconstruct the complete 433-byte grace predicate,', 'including its calendar-overflow fallback, against these bound helper/data edges.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['c065c66e289767577ddfa67d8f34d280c0b5573f41b5219a05706f8b843ad26c  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '8c8a7307f168296658561940dfab6a212c5bbba469f27ed1c6af7ecc189051f2  observations.json', 'e89c3f510b26caf4c184034d92c41f36067eeb0ab0ab0122a1d5a0135ee5d1a5  selected-disassembly.txt', 'ea6c5dbf0757b98870a95945c81444fc579f4ae4e42b6b0ab59db1c6ffd04fd8  validation.txt']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

from pathlib import Path as _ExactPath
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')
if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
    raise AssertionError('MANIFEST.sha256 exact mismatch')

def require(ok, label):
    if not ok: raise AssertionError(label)

def check_anchor(actual, expected):
    require(actual == bytes.fromhex(expected), 'instruction/dataflow anchor')

def run(census=False):
    im = load_image(ROOT/'artifacts/node/115/hl-node', SHA)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    rel = im.relative()
    def read(a,n):
        o=im.offset(a)
        return im.blob[o:o+n]
    bodies=[]; boundaries=set()
    _, unwind = eh_frame_records(im.blob, im.sections)
    for a,b in FDE.items():
        require(im.exact_fde(a)==(a,b),f'FDE {a:x}')
        raw=read(a,b-a); ins=list(md.disasm_lite(raw,a))
        require(sum(x[1] for x in ins)==b-a,'complete FDE decode')
        boundaries.update(x[0] for x in ins)
        bodies.append(dict(start=hex(a),end=hex(b),file_offset=hex(im.offset(a)),
                           sha256=hashlib.sha256(raw).hexdigest(),instructions=len(ins),
                           unwind=[r for r in unwind if r['start']==a]))
    for a,h in ANCHORS.items():
        require(a in boundaries, f'anchor boundary {a:x}')
        check_anchor(read(a,len(bytes.fromhex(h))),h)
    for a,v in RELS.items(): require(rel[a]==v,f'RELATIVE {a:x}')
    require(read(0x64f00f0,20)==bytes(16)+struct.pack('<I',3),'initial union/Once')
    require(read(0x63fdb10,24)==struct.pack('<QQQ',0,8,8),'vtable header')
    require(struct.unpack('<d',read(0x4597f8,8))[0]==180.0,'180 seconds')
    require(im.location(0x63fdad0,rel)==('library/std/src/sync/once.rs',219,20),'Once location')
    # Unique relocation referents establish the specific callback pairing.
    incoming={hex(v):[hex(k) for k,x in rel.items() if x==v]
              for v in (0x1543fb0,0x154d1c0,0x1567a40,0x1547310)}
    require(incoming=={'0x1543fb0':['0x63fdb30'],'0x154d1c0':['0x63fdb28'],
                      '0x1567a40':['0x64f00f0'],'0x1547310':['0x64e0b50']},'incoming relocation census')
    controls=0
    # Mutate each individual anchor byte below the image/body hash checks.
    for h in ANCHORS.values():
        original=bytes.fromhex(h)
        for n in range(len(original)):
            changed=bytearray(original); changed[n]^=1
            try: check_anchor(changed,h)
            except AssertionError: controls+=1
            else: raise AssertionError('accepted mutated anchor')
    for a,b in FDE.items():
        try: im.exact_fde(a+1)
        except Exception: controls+=1
        else: raise AssertionError('accepted interior as FDE start')
        require(im.exact_fde(a)!=(a,b+1),'accepted enlarged extent'); controls+=1
    # Selected callback must be +32, not its nearby +24 twin.
    require(rel[0x63fdb10+32] != rel[0x63fdb10+24],'vtable adjacent-slot control')
    controls+=1
    raw_lines=[]
    for a,b in SLICES:
        require(a in boundaries,'slice start boundary')
        rows=list(md.disasm_lite(read(a,b-a),a))
        require(sum(x[1] for x in rows)==b-a, f'slice end boundary {b:x}')
        raw_lines.append(f'[{a:#x},{b:#x})')
        for ip,size,mn,op in rows: raw_lines.append(f'{ip:08x} {read(ip,size).hex():30s} {mn} {op}'.rstrip())
    result=dict(target_sha256=SHA,coordinate='ELF virtual addresses; half-open ranges',
                fdes=bodies,relocations={hex(k):hex(v) for k,v in RELS.items()},
                incoming_relative=incoming,anchor_count=len(ANCHORS),
                rejected_controls=controls,
                tools={'python':sys.version.split()[0],'capstone':capstone.__version__,
                       'objdump':subprocess.check_output(['objdump','--version'],text=True).splitlines()[0]})
    if census:
        # GNU linear .text disassembly is a bounded census, not all possible indirect calls.
        watched={0x64f00f0,0x64f00f8,0x64f0100,0x63fdb10,0x64e0b50}
        hits=[]; direct=[]
        p=subprocess.Popen(['objdump','-d','--no-show-raw-insn','-j','.text',str(ROOT/'artifacts/node/115/hl-node')],stdout=subprocess.PIPE,text=True)
        for line in p.stdout:
            d=re.search(r'^\s*([0-9a-f]+):\s+(?:call|jmp)\s+([0-9a-f]+) ',line)
            if d and int(d[2],16) in (0x1547310,0x1543fb0,0x154d1c0,0x1567a40):
                direct.append(line.strip())
            m=re.search(r'^\s*([0-9a-f]+):.*# ([0-9a-f]+) ',line)
            if m and int(m[2],16) in watched:
                a=int(m[1],16)
                require(a in boundaries, f'new caller outside checked FDE {a:x}')
                hits.append(line.strip())
        require(p.wait()==0,'objdump census')
        result['rip_xrefs']=hits
        result['direct_xrefs']=direct
    return result,'\n'.join(raw_lines)+'\n'

if __name__=='__main__':
    ap=argparse.ArgumentParser(); ap.add_argument('--record',action='store_true'); ap.add_argument('--census',action='store_true')
    args=ap.parse_args(); result,raw=run(args.census)
    if args.record:
        (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n')
        (HERE/'selected-disassembly.txt').write_text(raw)
    else:
        saved=json.loads((HERE/'observations.json').read_text())
        # Tool versions are recorded; compatible versions may reproduce the evidence.
        saved.pop('tools'); result.pop('tools')
        if not args.census:
            saved.pop('rip_xrefs',None)
            saved.pop('direct_xrefs',None)
        require(result==saved,'recorded evidence changed')
        require(raw==(HERE/'selected-disassembly.txt').read_text(),'raw disassembly changed')
    print(json.dumps({'status':'pass','fdes':len(FDE),'anchors':len(ANCHORS),'rejected_controls':result['rejected_controls'],'census':args.census}))
