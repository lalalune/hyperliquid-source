"""RE-001 #3929. Trace the nested fee decoders, compare full unaligned extents."""
import json
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/'research/work-items/RE-001-node115-l1-ownership'))
from inventory import check, own, sha

FEE, TRIAL, USER, OUTER = 0x36a5440, 0x31d8560, 0x30673b0, 0x329f6a0
OT, OU = 0x451b950, 0x451a350
TYPES = {USER: 'UserFeeState', TRIAL: 'FeeTrial', OT: 'FeeTrial', OU: 'UserFeeState'}


def source(folder):
    found = {}
    for path in sorted(Path(folder).glob('alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o')):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if not s['st_size'] or '13ReadRefReader' not in s.name:
                    continue
                for a, typ in TYPES.items():
                    pattern = '18deserialize_option' if a in (OT, OU) else '9any_inner'
                    if typ not in s.name or pattern not in s.name:
                        continue
                    sec = elf.get_section(s['st_shndx'])
                    check(s['st_info']['type'] == 'STT_FUNC' and s['st_size'] == sec.data_size
                          and s['st_value'] == 0 and a not in found, s.name)
                    refs = elf.get_section_by_name('.rela'+sec.name)
                    found[a] = dict(symbol=s.name, length=s['st_size'], sha256=sha(sec.data()),
                                    relocation_count=refs.num_relocations())
    check(found.keys() == TYPES.keys(), 'missing compiler symbols')
    return found


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Nested fee state decoding', '', 'Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Source and comparison baseline `b63d78672951b554b8b8351e228a617755ccd626`.', 'All addresses are ELF VAs. Extents have exclusive ends. Static only.', '', '## Evidence', '', 'The [original inventory](../README.md) left one of four FeeRateMap', 'callers unallocated. [comparison.json](comparison.json) preserves the', 'two duplicate-field blocks, instruction and data addresses, calls relevant', 'to this path, target and compiled hashes and symbol lengths.', '', '* 0x30673b0 calls 0x36a5440 twice and 0x451b950 twice. Four LEAs at', '  0x3068d82..0x3068da4 converge on one length-one slice construction,', '  then a duplicate-field diagnostic. Their initial bytes spell s, t, r,', '  b. Reading past those bytes would incorrectly attribute adjacent', '  Vault and Bridge2 literals to this function.', '* 0x451b950 checks marker 0xc0 twice and its only call at 0x451ba06', '  reaches 0x31d8560. That callee references the FeeTrial three-element', '  diagnostic via slot 0x6462940 and builds duplicate diagnostics for', '  n, b and e. It also calls both 0x36a5440 and 0x2f58790.', '* 0x329f6a0 calls 0x30673b0 directly and via 0x451a350. The latter', '  has the same two marker tests and a single direct call. Its baseline', '  registration is a dependency comparison from an opaque container,', '  insufficient to name the payload. The outer caller stays unassigned.', '', '## Inference and implementation', '', 'The [existing Rust harness](../../RE-008-alt-exchange-book-records/harness/l/src/exch.rs)', 'defines UserFeeState with r, b, t, s including optional FeeRateMap and', 'FeeTrial fields. The field set and nested edges support this type at', '0x30673b0. The two smaller functions look like rmp-serde option decoders.', 'Treat them separately as generic dependencies. On the parent snapshot', 'plus its 0x36a5440 registration, propose **246** fee allocations, adding', "one UserFeeState specialization. Using this packet's candidate comparisons", 'gives 80 raw, 164 relocation-only, two unequal and zero unattempted in', 'that bounded proposal. The registry alone still lacks both long comparisons.', 'This counts typed visitor specializations by payload, consistent with the', 'parent allocation. It does not establish first-party authorship of', 'rmp-serde or exclude other fee functions.', '', '| Candidate | Target extent | Target bytes | Compiled bytes |', '|---|---|---:|---:|', '| UserFeeState any_inner | 0x30673b0..0x3068fcf | 7199 | 6799 |', '| FeeTrial any_inner | 0x31d8560..0x31d99bc | 5212 | 6235 |', '| Option UserFeeState | 0x451a350..0x451a47b | 299 | 242 |', '| Option FeeTrial | 0x451b950..0x451ba68 | 280 | 269 |', '', 'Two locked builds agree on all four complete STT_FUNC hashes. All fail', 'the extent check. No masks, truncation, byte credit or registration.', 'The 0x451a350 mismatch is for this typed candidate only. No change to', 'the earlier comparison. Field order, layout, defaults, downstream calls,', 'unwind equivalence and the outer type remain unresolved. Next compare', 'the nested option discriminant loads against Date and Boms layout variants.', '', '## Replay', '', 'From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,', 'pyelftools 0.33, rustc 1.95.0 (59807616e) and offline vendored inputs.', "This reuses the parent's exact release ThinLTO build with overflow checks.", '', '```sh', 'p=research/work-items/RE-001-node115-l1-ownership/nested', 'out=$(mktemp -d "$PWD/work/nested.XXXXXX")', 'export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"', 'for b in first second; do', '  (cd research/work-items/RE-008-alt-exchange-book-records/harness &&', '    CARGO_TARGET_DIR="$out/$b" cargo +1.95.0 build --release -j 4 --offline --locked)', 'done', 'python3 "$p/verify.py" "$out"/{first,second}/release/deps', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'make verify catalogue-check', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    print(own.SHA)
    built = source(sys.argv[1])
    check(built == source(sys.argv[2]), 'builds differ')
    im = own.Image(own.TARGET.read_bytes())
    ends = dict(own.load_fdes(im.data))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def read(p, n):
        o = im.offset(p)
        return im.data[o:o+n]

    rows = []
    for a, wanted in [(OUTER, [OU, USER]), (OU, [USER]), (USER, [FEE, OT, FEE, OT]),
                      (OT, [TRIAL]), (TRIAL, [0x2f58790, 0x2f58790, 0x2f58790, FEE])]:
        body = read(a, ends[a]-a)
        ins = list(md.disasm_lite(body, a))
        check(sum(n for _, n, _, _ in ins) == len(body), 'incomplete decode')
        decoded = {pc: (name, args) for pc, _, name, args in ins}
        calls, literals, nil, sizes = {}, {}, [], []
        for pc, n, op, args in ins:
            if op == 'call' and args.startswith('0x') and int(args, 16) in TYPES.keys() | {FEE, 0x2f58790}:
                calls[hex(pc)] = args
            if op == 'cmp' and args == 'al, 0xc0':
                nil.append(hex(pc))
            if op == 'mov' and args.startswith('qword ptr [rsp') and args.endswith(', 1'):
                sizes.append(hex(pc))
            m = own.RIP.search(args)
            if op == 'lea' and m:
                p = pc+n+int(m[2], 0)*(1 if m[1] == '+' else -1)
                literals[pc] = p
        check(list(calls.values()) == list(map(hex, wanted)), calls)
        row = dict(start=hex(a), end=hex(ends[a]), bytes=len(body), sha256=sha(body), calls=calls)
        if a in built:
            check(len(body) != built[a]['length'], 'reassess mismatch')
            row.update(candidate=built[a], comparison='extent-mismatch')
        if a in (OT, OU):
            check(len(nil) == 2 and sum(op == 'call' for _, _, op, _ in ins) == 1, 'option')
            row['nil_tests'] = nil
        if a in (USER, TRIAL):
            start, keys, length, fmt = ((0x3068d82, 'strb', 0x3068dac, 0x3068dd9)
                                        if a == USER else (0x31d9861, 'nbe', 0x31d987f, 0x31d989e))
            last = start+9*(len(keys)-1)
            for pc in range(start, last, 9):
                check(decoded[pc+7] == ('jmp', hex(last+7)), 'duplicate join')
            fields = {hex(pc): hex(literals[pc]) for pc in range(start, last+1, 9)}
            check(hex(length) in sizes and read(literals[fmt], 18) == b'\x11duplicate field `', 'diagnostic')
            check(''.join(read(int(p, 16), 1).decode() for p in fields.values()) == keys, 'keys')
            row.update(key_leas=fields, keys=keys, unit_length_pc=hex(length), duplicate_format=hex(literals[fmt]),
                       diagnostic_hex=read(start, fmt+7-start).hex())
        if a == TRIAL:
            p = literals[0x31d941c]
            text = read(im.relative[p], int.from_bytes(read(p+8, 8), 'little'))
            check(text == b'struct FeeTrial with 3 elements', 'FeeTrial record')
            row['expecting'] = [hex(p), text.decode()]
        rows.append(row)
        print(row['start'], len(body), built.get(a, {}).get('length'), calls)
    doc = dict(target_sha256=own.SHA, rows=rows)
    path = HERE/'comparison.json'
    if '--write' in sys.argv:
        path.write_text(json.dumps(doc, indent=2)+'\n')
    check(json.loads(path.read_text()) == doc, 'replay')


if __name__ == '__main__':
    main()
