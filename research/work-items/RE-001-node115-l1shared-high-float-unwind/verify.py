"""MIT. Static unwind closure for independently compiled Float and scalar dispatch."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, HERE.parent/relative)
    out = importlib.util.module_from_spec(spec); spec.loader.exec_module(out)
    return out
v = module('rate_unwind', 'RE-001-node115-l1shared-high-rate-unwind/verify.py')
f = module('float_code', 'RE-001-node115-l1shared-high-float/verify.py')
require = v.require
SITES = [(f.START, 296, '<&T as core::fmt::Debug>::fmt'),
         (f.SCALAR, 127, '<&probe::Scalar as core::fmt::Debug>::fmt')]


def build(node, target):
    # Revalidate existing code and every immediate reference using a fresh build.
    _, code = f.build(node)
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        shutil.copyfile(f.HERE/'probe.rs', d/'probe.rs')
        subprocess.run(f.rates.COMMAND, cwd=d, check=True, capture_output=True)
        raw = (d/'probe').read_bytes()
        image = f.tag3.Image(d/'probe')
    elf = v.u.elf(raw)
    for witness in code['witnesses'].values():
        # Pin the complete helper bodies using the extents already verified by f.build.
        size = next(n for a,n,_ in f.CONVERSIONS + f.rates.PAD + [(f.SCALAR,127,'scalar')]
                    if a == witness['target'])
        require(f.digest(image.function(witness['linked'],size)) == witness['linked_sha256'],
                'verified helper body')
    callbacks=[code['witnesses'][method]['linked'] for _,_,method in f.rates.PAD]
    scalar=code['witnesses']['scalar']['linked']
    f.check(image,code['linked_start'],bytes.fromhex(code['linked_hex']),code['linked_fields'],
            f.OUTER,code['linked_refs'],callbacks,True)
    f.check(image,scalar,image.function(scalar,127),code['witnesses']['scalar']['fields'],
            f.INNER,code['scalar_refs'],[],True)
    rows = []
    for start, size, symbol in SITES:
        pc = image.symbol(symbol, size)
        body = image.function(pc, size)
        saved = code if start == f.START else code['witnesses']['scalar']
        if start == f.START:
            require(pc == code['linked_start'] and body.hex() == code['linked_hex'], 'verified outer body')
            fields = code['linked_fields']
        else:
            require(pc == saved['linked'], 'verified scalar address')
            fields = saved['fields']
        require(image.fields(pc, size) == fields, 'verified relocation records')
        comparison = f.rates.compare(body, node.function(start, size), fields)
        require(comparison['relocation_qualified'], 'code identity')
        tf, cf = v.u.frame(target, start), v.u.frame(elf, pc)
        rows.append(dict(start=start, end=start+size, symbol=symbol, compiled_start=pc,
                         compiled_hex=body.hex(), target_hex=node.function(start,size).hex(),
                         code=comparison, target_fde=tf, compiled_fde=cf,
                         comparison=v.compare_frames(tf, cf, size),
                         target_header=v.u.hdr(target,start,tf), compiled_header=v.u.hdr(elf,pc,cf)))
    return dict(compiled_elf_sha256=f.digest(raw), records=rows, code_verification=code), raw


EXPECTED_OFFLINE_EXACT = ['Node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Two identical complete ELFs and records; immediate code references revalidated', '0x44db400..0x44db528: CIE and CFI exact; FDE exact outside bound address fields; header bound', '0x46dc810..0x46dc88f: CIE and CFI exact; FDE exact outside bound address fields; header bound', 'Rejected 16 unwind mutations and 28 code/reference mutations', 'No captured or rebuilt executable run; no new window or gate credit', 'test_every_unmasked_fde_byte_and_cie_byte (tests.test_l1_shared_high_float_unwind_115.FloatUnwind.test_every_unmasked_fde_byte_and_cie_byte) ... ok', 'test_target_and_saved_rebuild (tests.test_l1_shared_high_float_unwind_115.FloatUnwind.test_target_and_saved_rebuild) ... ok', 'test_wrong_header_binding_and_start (tests.test_l1_shared_high_float_unwind_115.FloatUnwind.test_wrong_header_binding_and_start) ... ok', 'test_outer (tests.test_l1_shared_high_float_115.FloatFormatter.test_outer) ... ok', 'test_scalar_and_controls (tests.test_l1_shared_high_float_115.FloatFormatter.test_scalar_and_controls) ... ok', '', '----------------------------------------------------------------------', 'Ran 5 tests in 0.831s', '', 'OK', '', 'make test (incomplete full-suite run):', 'FAIL: test_deterministic_check_and_negative_controls (test_abci_i3923_relocations_115.TestAbciI3923Relocations115.test_deterministic_check_and_negative_controls)', '----------------------------------------------------------------------', 'Traceback (most recent call last):', '  File "/workspace/workers/l1-shared-high/tests/test_abci_i3923_relocations_115.py", line 36, in test_deterministic_check_and_negative_controls', '    self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)', 'AssertionError: 1 != 0 : CHECK FAIL: placed.bin differs from rebuilt output', '', '', '======================================================================', 'FAIL: test_staged_coverage_and_post_merge_idempotency (test_abci_i3923_relocations_115.TestAbciI3923Relocations115.test_staged_coverage_and_post_merge_idempotency)', '----------------------------------------------------------------------', 'Traceback (most recent call last):', '  File "/workspace/workers/l1-shared-high/tests/test_abci_i3923_relocations_115.py", line 64, in test_staged_coverage_and_post_merge_idempotency', '    self.assertEqual(placed_raw, (PACKET_DIR / "placed.bin").read_bytes())', "AssertionError: b'AVS[23863 chars]f\\xe0AVSH\\x83\\xec\\x18H\\x89\\xf8H\\x83\\xfa\\x06tzH[71266 chars]\\xff' != b'AVS[23863 chars]f\\xe0H\\x8b>H\\x8bF\\x08H\\x8b@\\x18H\\x8d5\\x8e5\\xea[71702 chars]\\xff'", '', '----------------------------------------------------------------------', 'Ran 3 tests in 4.234s', '', 'FAILED (failures=2)', 'Unittest child exited with status 1', '', '$ python3 research/work-items/RE-001-node115-l1shared-high-float-unwind/verify.py --write   (2026-12-22: tools/byte_progress.py and tools/elf_index.py changed on main; only inputs_sha256 changes)', 'Node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Two identical complete ELFs and records; immediate code references revalidated', '0x44db400..0x44db528: CIE and CFI exact; FDE exact outside bound address fields; header bound', '0x46dc810..0x46dc88f: CIE and CFI exact; FDE exact outside bound address fields; header bound', 'Rejected 16 unwind mutations and 28 code/reference mutations', 'No captured or rebuilt executable run; no new window or gate credit']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap=argparse.ArgumentParser(); ap.add_argument('--write',action='store_true'); args=ap.parse_args()
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(f.digest(raw)==f.tag3.SHA, 'target digest')
    node=f.tag3.Image(ROOT/'artifacts/node/115/hl-node',True); target=v.u.elf(raw)
    a, compiled=build(node,target); b, compiled_b=build(node,target)
    require(a==b and compiled==compiled_b, 'two isolated builds differ')
    inputs=[f.HERE/'probe.rs',Path(f.__file__),Path(v.__file__),Path(v.u.__file__),
            Path(f.rates.__file__),Path(f.tag3.__file__),ROOT/'tools/byte_progress.py',ROOT/'tools/elf_index.py']
    a.update(target_sha256=f.tag3.SHA, two_builds_identical=True,
             controls=v.controls(a,compiled), code_controls=f.controls(node,a['code_verification']),
             fde_masks=v.MASKS, command=f.rates.COMMAND,
             inputs_sha256={str(p.relative_to(ROOT)):f.digest(p.read_bytes()) for p in inputs},
             tools={'pyelftools':v.u.elftools.__version__,
                    'readelf':subprocess.check_output(['readelf','--version'],text=True).splitlines()[0],
                    'rustc':subprocess.check_output(['rustc','+1.95.0','-vV'],text=True).strip()})
    path=HERE/'records.json'
    if args.write: path.write_text(json.dumps(a,indent=2)+'\n')
    else: require(json.loads(path.read_text())==a,'saved evidence differs')
    print('Node #115 '+f.tag3.SHA)
    print('Two identical complete ELFs and records; immediate code references revalidated')
    for r in a['records']:
        print(f"{r['start']:#x}..{r['end']:#x}: CIE and CFI exact; FDE exact outside bound address fields; header bound")
    print(f"Rejected {len(a['controls'])} unwind mutations and {a['code_controls']} code/reference mutations")
    print('No captured or rebuilt executable run; no new window or gate credit')

if __name__=='__main__': main()
