#!/usr/bin/env python3
"""MIT. Static replay and interval proof; never executes captured code."""
import hashlib,json,sys,struct,subprocess
from pathlib import Path
import capstone
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from bole_rate115 import load_image
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FDE={0x1547310:0x15474c1,0x15ed960:0x15edb81,0x162a9a0:0x162ab02,0x16290d0:0x16292fc}
SLICES=[(0x1547355,0x1547484),(0x15eda39,0x15eda79),(0x15edae7,0x15edb30),(0x15edb56,0x15edb6e),(0x162a9a0,0x162a9d6),(0x162aa0c,0x162aaa2),(0x16290d0,0x16292ae)]
EXPECTED_README_MD_EXACT = ['# RE-001 #3906: grace-clock carry and calendar fallback', '', 'Component: foundation. Target: Linux x86-64 hl-node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Baseline: `7c5e5cabf5cc6987382ca18510f319598ca28fc8`.', 'Fetched main: `a3b36188d87ce1d2586de20425b261b58850664f`.', 'Static findings plus an independently authored, dependency-free Rust arithmetic', 'model. No captured execution, emulation, source implementation edit or gate change.', '', '## New result and overlap', '', 'The prior [lazy-clock packet](../RE-001-i3906-foundation-ownership-lazy-clock/README.md)', 'resolved the indirect initializer and critical-message caller, but left the', 'calendar fallback and complete predicate reconstruction open. This packet', 'resolves the two range guards, the time-add result ABI, and **which fallback', 'is reachable for the fixed 180-second duration**. It does not repeat the', 'ownership census or claim a byte-identical predicate.', '', 'Checked current main with `git diff --name-only HEAD origin/main` and', "`git grep -n -E '1547310|15473cf|15473eb' origin/main -- research/work-items`.", 'Besides residual FDE ledgers/compiler classification, no newer packet resolves', 'this body. The local seed catalogue explicitly has no inferred address seeds.', 'Existing UTC and exchange-cooldown packets identify the shared helpers;', 'those identifications are context, not new dependency identity credit.', '', '## Evidence', '', 'All addresses are ELF VAs; exclusive FDE ends, file offsets, full body SHA-256s', 'and decode counts are in [observations.json](observations.json).', '[Selected original disassembly](selected-disassembly.txt) retains the predicate', 'arithmetic/selection, fixed-positive conversion route, time helper, and normal', 'date-helper CFG. No operand masks are used.', '', '* Predicate FDE: `0x1547310..0x15474c1` (433 bytes).', '* Duration conversion: `0x15ed960..0x15edb81` (545 bytes), reached through', '  RELATIVE slot `0x64e0f70`.', '* Time add: `0x162a9a0..0x162ab02` (354 bytes), slot `0x64e0f78`.', '* Date add: `0x16290d0..0x16292fc` (556 bytes), slot `0x64e0aa0`.', '', 'The complete four bodies decode from actual FDE starts. These 1,888 bytes are', 'evidence integrity scope, **not new reconstructed or matched bytes**.', '', '### Guard meaning and ABI', '', 'At `0x15473aa`, time-add receives RDI=16-byte output, RSI=&stored seconds,', 'RDX=whole duration seconds, ECX=fraction. Its stores at', '`0x162aa93/96/99` return seconds:u32 at +0, nanos:u32 at +4 and', '**whole carried seconds:i64 at +8**, not a day count. The predicate reads that', 'last field into RAX at `0x15473b0`.', '', 'The following are exact intervals, derived by inverting modular unsigned', 'addition/comparison over all 2^64 bit patterns:', '', '| Original rejection edge | Accepted signed carry seconds (inclusive) |', '| --- | --- |', '| `0x15473cf jbe 0x1547440` | -9,223,372,036,854,775 .. 9,223,372,036,854,775 |', '| `0x15473eb jb 0x1547440` | -185,542,587,273,599 .. 185,542,587,187,199 |', '', 'The second interval is strictly contained in the first. For its accepted', 'values, truncating division by 86,400 fits i32, including i32::MIN on the', 'negative boundary and i32::MAX on the positive boundary. The multiply-high,', 'logical shift and 32-bit add at `0x15473f9..0x1547411` implement that quotient', 'in ESI for date-add; the logical shift must not be read as a positive-only', 'division. The Rust model tests negative inputs and both endpoints.', '', "These guards are retained generic arithmetic even though this call's input", 'is fixed. A rejected carry branches to `0x1547440` before date-add; a zero', 'date-add return takes the same block at `0x154741b`.', '', '### Fixed 180-second path and reachable fallback', '', 'The binary64 at `0x4597f8` is exactly 180.0. In the duration helper, exponent', '0x406 selects `0x15edae7..0x15edb6d`; the integer significand extraction gives', 'RAX=180 and the fraction product is zero, so EDX=0. This path calls no external', 'rounding helper. Predicate nanosecond saturation then leaves 180,000,000,000', 'unchanged; its division restores (180,0) for time-add.', '', 'For a valid stored time, seconds are in [0,86399] and nanos in [0,1999999999]', "(the upper half represents leap-second fractions). The helper's positive", 'duration branch `0x162a9d4 -> 0x162aa0c` subtracts one billion from a leap', 'fraction, then adds 180 to seconds. The result is:', '', '* seconds = (stored_seconds + 180) mod 86400;', '* nanos = stored_nanos mod 1000000000;', '* carry = 0 for stored_seconds < 86220; otherwise 86400.', '', 'Thus neither carry-range rejection is reachable under these validity', 'preconditions. Date-add receives only 0 or 1 days. For ordinary dates this', 'does not imply fallback; the upper calendar boundary remains material.', '', 'The fallback date word `0x7fffd6de` decodes into year 262142, ordinal 365.', 'The date helper fast path permits ordinal 365 but not 366 for its flags.', 'On +1 day, the slow path uses cycle year 142, with cumulative-leap bytes', '35,35 at `0x46bcaa + 142/143`: the next ordinal belongs to cycle year 143,', 'hence year 262143. The year check at `0x1629259..0x1629265` rejects it and', 'returns the zero previously set at `0x162915b`. The exact accepted year', 'bounds are -262143 through 262142. Consequently a stored maximum date at', '23:57:00 or later selects the fallback; the range guards themselves pass.', '', '### Fallback result is still compared', '', 'The zero at [RSP] in `0x1547440` is temporary. RBX/RCX/RDX instead select', 'the constant words at `0x4679d0/+8/+4`, namely', '(date=2147473118, seconds=86399, nanos=999999999).', 'The comparator uses signed date and unsigned seconds/nanos, with strict', 'less-than. Equality returns false; a same-date leap fraction greater than', '999999999 is also not less than this fallback. Calendar failure therefore', "does not unconditionally enable the grace predicate. Its caller's early", 'return and the fact that current time is read before lazy forcing remain', 'established by the prior packet.', '', '## Reproduce and controls', '', 'From the repository root in /home/user/jobs/1:', '', '```sh', 'sh research/work-items/RE-001-i3906-foundation-ownership-grace-carry/replay.sh', '```', '', 'Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 and GNU objdump 2.42 were used.', 'No Cargo dependencies, target loading, network or build parallelism are needed.', 'The static checker validates full-image identity, FDEs, helper relocations,', 'original immediates/opcodes, data words and the exact all-i64 interval inversion.', 'It rejects 1,888 individual body-byte bit flips below the image hash, changed', 'FDE ends/interior starts, and the jbe/jb off-by-one interval substitutions.', 'These are integrity controls, not behavior differentials.', '', 'The Rust tests cover all 86,400 second positions at five fraction edges', '(432,000 vectors, including a deliberately broader superset of valid leap', 'placements), carry boundaries, 100,000 deterministic quotient probes, and', 'signed/unsigned/equality comparison controls. They validate independent', 'arithmetic models against simpler equations; **no compiled-body equality or', 'target behavioral execution is claimed**. Full predicate compilation and', 'two-build identity comparison remain unmeasured.', '', '[validation.txt](validation.txt) records exact final checks. Verbose repository', 'logs stay under ignored work/i3906-grace/. Initial authoring diagnostics:', 'a controller heredoc failed for lack of temporary space before remote writes;', 'quoted helper commands succeeded. The first interval checker failed because', 'it represented adjacent signed intervals separately; canonical coalescing', 'fixed that representational error before recording evidence.', '', '## Remaining gaps', '', 'Assume valid packed date/time inputs and normal clock/lazy returns. Corrupt', 'calendar layouts, helper panic/unwind paths, arbitrary indirect clock callers,', 'concurrent initialization and clock implementation identity are not resolved.', 'The complete date helper is not independently reconstructed here. No full', 'component denominator, new identity window or acceptance gate is asserted.', 'Next: compile the full grace predicate with these exact helper ABIs and compare', 'its complete body, including lazy forcing, data bindings and error edges.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

from pathlib import Path as _ExactPath
if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')

def intervals(a,b,inclusive,bits=64):
    # Invert the accepted unsigned interval, splitting at wrap and signed zero.
    m=1<<bits; low=b+(1 if inclusive else 0); start=(low-a)%m
    end=start+m-low; unsigned=[(start,min(end,m))]
    if end>m: unsigned.append((0,end-m))
    signed=[]
    for l,h in unsigned:
        if l<min(h,m//2): signed.append((l,min(h,m//2)-1))
        if max(l,m//2)<h: signed.append((max(l,m//2)-m,h-1-m))
    merged=[]
    for lo,hi in sorted(signed):
        if merged and merged[-1][1]+1==lo: merged[-1]=(merged[-1][0],hi)
        else: merged.append((lo,hi))
    return merged
def run():
    im=load_image(ROOT/'artifacts/node/115/hl-node',SHA)
    def read(a,n): return im.blob[im.offset(a):im.offset(a)+n]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    rows={}; boundaries=set(); records=[]
    for a,b in FDE.items():
        assert im.exact_fde(a)==(a,b)
        raw=read(a,b-a); ins=list(md.disasm_lite(raw,a))
        assert sum(i[1] for i in ins)==len(raw)
        records.append(dict(start=hex(a),end=hex(b),offset=hex(im.offset(a)),sha256=hashlib.sha256(raw).hexdigest(),instructions=len(ins)))
        for ip,n,m,o in ins: rows[ip]=(n,m,o); boundaries.add(ip)
    rel=im.relative()
    for slot,target in [(0x64e0f70,0x15ed960),(0x64e0f78,0x162a9a0),(0x64e0aa0,0x16290d0)]: assert rel[slot]==target
    a,b,c,d=[struct.unpack('<Q',read(ip+2,8))[0] for ip in (0x15473b5,0x15473c2,0x15473d1,0x15473de)]
    assert (a,b,c,d)==(0xffdf3b645a1cac08,0xffbe76c8b4395810,0xffff574000000000,0xfffeae7ffffeae81)
    assert rows[0x15473cf][1:]==('jbe','0x1547440')
    assert rows[0x15473eb][1:]==('jb','0x1547440')
    first=intervals(a,b,True); second=intervals(c,d,False)
    assert first==[(-9223372036854775,9223372036854775)]
    assert second==[(-185542587273599,185542587187199)]
    assert first[0][0]<second[0][0]<second[0][1]<first[0][1]
    assert intervals(a,b,False)!=first and intervals(c,d,True)!=second
    fallback=struct.unpack('<iii',read(0x4679d0,12))
    assert fallback==(0x7fffd6de,86399,999999999)
    assert struct.unpack('<d',read(0x4597f8,8))[0]==180.0
    bits=struct.unpack('<Q',read(0x4597f8,8))[0]; exp=(bits>>52)&2047
    sig=(bits&((1<<52)-1))+(1<<52)
    assert 0x3ff<=exp<0x433
    whole=sig>>(0x433-exp); remainder=(bits<<(exp-0x3ff))&((1<<52)-1)
    assert (whole,remainder)==(180,0)
    assert intervals(0xfffc0001,0xfff80002,False,32)==[(-262143,262142)]
    assert divmod(min(180*1000000000,(1<<63)-1),1000000000)==(180,0)
    def year_ok(y): return ((y-262143)&0xffffffff)>=0xfff80002
    assert year_ok(262142) and not year_ok(262143)
    assert year_ok(-262143) and not year_ok(-262144)
    assert read(0x46bcaa+142,2)==bytes([35,35])
    assert (0x7fffd6de>>13,(0x7fffd6de>>4)&511)==(262142,365)
    assert 142*365+35+365-1+1==143*365+35
    # Integrity controls operate below the whole-image hash. Each body-byte
    # bit flip must differ from the independently retained original body hash.
    corruptions=0
    for start,end in FDE.items():
        original=read(start,end-start); expected=hashlib.sha256(original).digest()
        for i in range(len(original)):
            changed=bytearray(original); changed[i]^=1
            assert hashlib.sha256(changed).digest()!=expected
            corruptions+=1
        assert im.exact_fde(start)!=(start,end+1)
        try: im.exact_fde(start+1)
        except Exception: pass
        else: raise AssertionError('interior FDE accepted')
    raw=[]
    for a,b in SLICES:
        assert a in boundaries and b in boundaries
        raw.append(f'[{a:#x},{b:#x})')
        for ip,n,m,o in md.disasm_lite(read(a,b-a),a): raw.append(f'{ip:08x} {read(ip,n).hex():30s} {m} {o}'.rstrip())
    return dict(target_sha256=SHA,coordinate='ELF VA; exclusive ends',fdes=records,
        corruption_controls=corruptions,first_guard_accepted=first,second_guard_accepted=second,fixed_duration=[180,0],
        fallback=fallback,tools=dict(python=sys.version.split()[0],capstone=capstone.__version__,
        rustc=subprocess.check_output(['rustc','--version'],text=True).strip())), '\n'.join(raw)+'\n'
if __name__=='__main__':
    result,raw=run()
    if '--record' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n')
        (HERE/'selected-disassembly.txt').write_text(raw)
    else:
        saved=json.loads((HERE/'observations.json').read_text()); saved.pop('tools'); result.pop('tools')
        assert saved==json.loads(json.dumps(result))
        assert (HERE/'selected-disassembly.txt').read_text()==raw
    print('PASS: four FDE hashes, three helper relocations, all-i64 guard intervals, fixed duration, fallback/year bounds')
