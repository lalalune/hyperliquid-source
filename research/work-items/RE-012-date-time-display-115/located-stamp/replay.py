"""Static timestamp reader and position evidence."""
import re
import runpy
import sys
from pathlib import Path

packet = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
ordinal = runpy.run_path(str(packet.parent / "ordinal-stamp/replay.py"))
from replay import body, references, image, rela

checked = ordinal["checked"]
from hashlib import sha256
from replay import md

calls = {}
slots = {}
for a,z,h in [
    (0x15961f0,0x159632c,"0d040ace572d42a6054f9529e2a8b1b0a588d6ffce6cfbb47ef517e1d78f9c3f"),
    (0x159ce10,0x159ce65,"d943476cdbc09afc6f9e05690c4f821809914d66deed6f9c59297c1f6cfd3216"),
    (0x15766c0,0x1576707,"f5037dd9df9128b64f9cf709c88d8b117ec99250335bbcc7fef213d8b6dbe3ae"),
    (0x5c56920,0x5c569d8,"dd8f59ca2641bd1cb4e8dd2c2b61b12660f9cc9e7c004a7aeb708cdc018b7bbd"),
    (0x5c54800,0x5c54879,"2bc50bcae9da6c3c66381e2a0ae9db4df213bf8b14f35956340107da51e342a5"),
    (0x1575390,0x15753f6,"2809aa30bb0889451ca725fd28083c61a5f72e7c714743cad5e34ec2d09ab9ac"),
    (0x5c56b60,0x5c56dcb,"b1116896f7e5f7ff18d8470564122213279503bdac661f09354a01582600a508"),
]:
    ins=body(a,z)
    checked(image[a-4096:z-4096],h)
    slots.update(references(ins))
    calls.update({i.address:i for i in ins})

for site,dest in [(0x15962c3,0x15711c0),(0x1596267,0x1575390),(0x159630f,0x159ce10),
                  (0x159ce24,0x15766c0),(0x15766d6,0x5c56920),(0x15753b6,0x5c56920)]:
    original=calls[site]
    assert original.mnemonic=="call" and original.operands[0].imm==dest
    corrupt=bytearray(original.bytes)
    corrupt[1]^=1
    assert next(md.disasm(corrupt,site)).operands[0].imm!=dest
    print(hex(site),hex(dest),"displacement mutation detected")
for site,slot,dest in [(0x159629b,0x64e08f8,0x5c56b60),(0x15766e8,0x64e0b08,0x5c54800),
                       (0x15753c8,0x64e0b08,0x5c54800),(0x159ce36,0x64df4a0,0x635de30),
                       (0x5c54824,0x64df480,0x6355830)]:
    assert slots[site]==slot
    row,=re.findall(rf"^{slot:016x} .*?R_X86_64_RELATIVE +{dest:x}$",rela,re.M)
    print(hex(site),row)
mask=calls[0x1596218].operands[1].imm
assert [i for i in range(64) if mask>>i&1]==[9,10,13,32]
assert calls[0x159ce17].operands[0].mem.disp==24
assert calls[0x159ce1c].operands[0].imm==0x159ce3f
for name in ("json-string-scanner","json-error-position"):
    path=Path("src/node115-"+name+"/lib.rs")
    print(path,sha256(path.read_bytes()).hexdigest())
