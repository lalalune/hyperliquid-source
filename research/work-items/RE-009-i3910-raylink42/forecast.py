"""Compute the #115 placements without any bytes of the 22 bodies."""
import sys
from model import DIGEST, P, read, check_file, dump, require, roots, sha, struct, destination
from exterior import Exterior, exterior_roles
import collections42
import geometry42
import joins42


def make(fill):
    view = Exterior(fill)
    codes = roots()
    roles,large,peers,exterior = exterior_roles(view,codes)
    collections,order = collections42.predictions(view,codes,peers,large)
    positions,runs = geometry42.predict(view,codes,collections)
    length = collections[0x3c56090][0x2c7]
    extra,joins = joins42.additions(view,runs,positions,length,roles)
    windows = []
    compiled = bytearray()
    totals = {}
    for a,model in codes.items():
        raw = bytearray.fromhex(model['body'])
        placements = []
        for f in model['fields']:
            key,role = f['offset'],f['role']
            if role in roles:
                rule,dst = 'exterior',roles[role]
            elif key in collections.get(a,{}):
                rule,dst = 'collection',collections[a][key]
            elif key in positions.get(a,{}):
                rule,dst = 'sequence',positions[a][key]
            else:
                rule,dst = 'receiver',extra[a][key]['address']
            totals[rule] = totals.get(rule,0)+1
            require(raw[key:key+4]==bytes(4), 'original displacement not cleared')
            # The predicted endpoint includes any offset in a symbol.
            # Recover its base for the recorded addend, then apply S+A-P.
            sym = dst - 4 - f['addend']
            struct.pack_into('<i', raw, key, sym + f['addend'] - a - key)
            require(destination(raw,a,key)==dst, 'placement')
            if f['kind']==9:
                require(view.contains('.got',dst,8), 'GOT')
            elif f['kind']==4:
                require(dst in view.elf.fdes or dst in view.plt.values(), 'branch')
            elif role in ('leaf','field'):
                require(dst in view.tables,'descriptor')
            else:
                require(view.contains('.rodata',dst,1),'literal')
            placements.append(dict(offset=key,rule=rule,role=role,operand=hex(dst),
                                   kind=f['kind'],addend=f['addend'],
                                   points_to=hex(view.pointer[dst]) if dst in view.pointer else None))
        windows.append(dict(start=hex(a),offset=len(compiled),length=len(raw),digest=sha(raw),
                            fields=placements))
        compiled.extend(raw)
    proof = dict(target=DIGEST,sha256=sha(compiled),totals=totals,exterior=exterior,
                 collections=order,geometry=runs,joins=joins,windows=windows)
    return bytes(compiled),proof


def forecast(write=False):
    first = make(0)
    require(first==make(0xcc),'jointly blinded forecasts differ')
    raw,proof = first
    check_file('forecast.bin',raw,write)
    check_file('forecast.json',dump(proof),write)
    print('both fills agree',len(raw),sha(raw))
    print(len(proof['windows']),'subjects',sum(proof['totals'].values()),'predictions',proof['totals'])
    print('forecast.json',sha(dump(proof)))
    return first


if __name__=='__main__':
    forecast('--save' in sys.argv)
