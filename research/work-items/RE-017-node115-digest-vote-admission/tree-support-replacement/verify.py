"""Derive tree layouts from both #115 digest-vote insertion helpers."""
from pathlib import Path
import runpy
import subprocess as sp

folder = Path(__file__).parent
prior = runpy.run_path(str(folder.parent/'flat-support-replacement'/'verify.py'))
data = prior['inputs']()
rel = next(line for line in sp.check_output(['readelf','-rW',prior['binary']],text=True).splitlines()
           if line.startswith('00000000064dfb50 '))
assert 'R_X86_64_GLOB_DAT' in rel and 'memcmp@GLIBC_2.2.5' in rel
print(rel)


def decode(image, verbose=True):
    args = []
    for start, stop, load, count, init, key, width, step, advance, hit, edge, copy, end in [
        (0x2dc0b92,0x2dc0c84,0x2dc0bb5,0x2dc0bbc,0x2dc0bda,0x2dc0be7,
         0x2dc0c02,0x2dc0c1c,0x2dc0c23,0x2dc0c30,0x2dc0c6a,0x2dc0c84,0x2dc0cdb),
        (0x2dc1162,0x2dc1234,0x2dc1185,0x2dc118c,0x2dc11a0,0x2dc11ae,
         0x2dc11bb,0x2dc11d4,0x2dc11db,0x2dc11e8,0x2dc121a,0x2dc1234,0x2dc128b)]:
        ins = {i.address:i for i in prior['span'](image,start,stop,verbose)}
        assert load+ins[load].size+ins[load].operands[1].mem.disp == 0x64dfb50
        assert ins[count].operands[1].size == 2
        count_off = ins[count].operands[1].mem.disp
        key_off = 0 if ins[key].op_str == 'ebp, ebp' else ins[key].operands[1].imm
        size = ins[width].operands[1].imm
        assert size == ins[advance].operands[1].imm
        stride = -ins[step].operands[1].imm
        assert stride == prior['copies'](image,copy,end,verbose)
        value_off = stride-ins[init].operands[1].imm
        assert ins[hit].mnemonic == 'je'
        assert ins[ins[hit].operands[0].imm].op_str == 'r13, r15'
        child = ins[edge].operands[1].mem
        assert child.scale == 8
        assert (size,key_off,value_off,stride,count_off,child.disp) in [
            (20,800,8,72,1022,1024),(32,0,360,72,1154,1160)]
        args.extend([size,key_off,value_off,stride,count_off,child.disp])
    return args


args = decode(data)
for va in [0x2dc0bc0,0x2dc11a3,0x2dc0c1f,0x2dc11e8,0x2dc121e,0x2dc0c03,0x2dc1188]:
    bad = bytearray(data)
    bad[va-4096] ^= 1
    try:
        decode(bad,False)
    except AssertionError:
        print('rejected mutation',hex(va))
    else:
        raise ValueError(hex(va))
print('key width/base, value base/stride, count, edges',args,flush=True)
prior['differential'](folder,args)
