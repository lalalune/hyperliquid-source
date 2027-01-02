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
    if not (HERE.parent/relative).is_file(): raise ValueError('missing module ' + relative)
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


def main():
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
