"""Synthetic #115 file bodies. Duplicate keys are retained on the wire."""
from ipaddress import IPv4Address as IP
import json


def pack(value):
    if isinstance(value,bytes):
        return value
    if value is None:
        return b'\xc0'
    if isinstance(value,bool):
        return b'\xc3' if value else b'\xc2'
    if isinstance(value,int):
        return bytes([value]) if value<128 else bytes([0xcc,value])
    if isinstance(value,str):
        s = value.encode()
        assert len(s)<32
        return bytes([160+len(s)])+s
    if isinstance(value,list):
        header = bytes([144+len(value)]) if len(value)<16 else b'\xdc'+len(value).to_bytes(2,'big')
        return header+b''.join(pack(item) for item in value)
    assert isinstance(value,dict) and len(value)<16
    return bytes([128+len(value)])+b''.join(pack(k)+pack(v) for k,v in value.items())


def cases():
    good = [['192.0.2.1','blue',True]]
    for b in [b'{}',b'[]',b'\n [ ] \t\r']:
        yield 'json',b,[]
    for v in ['{"name":"blue","allowed":true}','{"allowed":true,"name":"blue"}',
              '[true,"blue"]','{"name":"blue","allowed":true,"other":[1,2]}',
              '{"name":"b\\u006cue","allowed":true}']:
        yield 'json',('{"192.0.2.1":'+v+'}').encode(),good
        yield 'json',('[["192.0.2.1",'+v+']]').encode(),good
    for v in ['{}','{"name":"blue"}','{"allowed":true}','{"allowed":1,"name":"blue"}',
              '{"allowed":true,"allowed":false,"name":"blue"}',
              '{"allowed":false,"name":"blue","name":"b"}','[]','[true]','["blue",true]',
              '[true,"blue",3]','false','null','[false,null]']:
        yield 'json',('{"192.0.2.1":'+v+'}').encode(),None
    for bad in [b'',b'null',b'{}x',b'{"x":[true,"a"]}',b'{"256.0.0.1":[true,""]}',
                b'{"192.0.2.01":[true,"abc"]}',b'[[[192,0,2,1],[true,""]]]',
                b'{"192.0.2.1":[true,"a"],"192.0.2.1":[false,"b"]}',
                b'[["192.0.2.1",[false,"a"]],["192.0.2.1",[false,"b"]]]']:
        yield 'json',bad,None
    addr = [192,0,2,1]
    for ip in [pack(addr),b'\xc4\x04'+bytes(addr)]:
        for v in [{'name':'blue','allowed':True},[True,'blue'],
                  {'name':'blue','allowed':True,'extra':5}]:
            for wire in [pack({ip:v}),pack([[ip,v]])]:
                yield 'rmp',wire,good
                yield 'rmp',wire+b'\x00\xff',good
    for b in [b'\x90',b'\x80']:
        yield 'rmp',b,[]
    for wire in [b'',b'\xc0',pack({'192.0.2.1':[True,'a']}),pack([[addr,[1,'x']]]),
                 pack([[addr,[True]]]),pack([[addr,['x',True]]]),
                 pack([[addr,[True,'x']],[addr,[False,'y']]]),
                 pack([[addr,{'name':'a'}]]),pack([[addr,{'allowed':False}]]),
                 pack([[addr,[True,'x']]])[:-1]]:
        yield 'rmp',wire,None
    for n in (1,2,3,4,5,9,11,12,15,16,17,20,21,31,32,44,63,64,65,66,83,101):
        rows = [[f'198.51.100.{i+1}',('red'+str(i) if i%3 else ''),bool(i%2)] for i in range(n)]
        rev = rows[::-1]
        doc = {ip:{'name':name,'allowed':yes} for ip,name,yes in rev}
        pairs = [[ip,[yes,name]] for ip,name,yes in rev]
        rmp = [[list(IP(ip).packed),[yes,name]] for ip,name,yes in rev]
        for q in [doc,pairs]:
            yield 'json',json.dumps(q,separators=(',',':')).encode(),rows
        yield 'rmp',pack(rmp),rows
        if n in (2,21,65):
            yield 'json',json.dumps(pairs+pairs[:1]).encode(),None
            yield 'rmp',pack(rmp+rmp[:1]),None
