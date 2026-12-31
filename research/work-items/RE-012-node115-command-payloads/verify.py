"""RE-012. Differential vectors from #115's selected-command extractor."""
from collections import Counter
from hashlib import sha256
import json
import sys

from commands import (
    ADDRESS, COMMAND, FLAG, HERE, HEX, IP, OCTETS, OWNED, SETTINGS, U64, VALUE, Commands, require, x,
)

SLOTS = {0x64e0b88:ADDRESS, 0x64e0b90:HEX, 0x64ebcb8:SETTINGS, 0x64e14f8:IP,
         0x64df830:0x1680c10, 0x64df6a0:0x1680c30, 0x64df6e8:0x141e3a0, 0x64df480:0x6355830}
RUN = ['run-non-validator','run-validator']
PROFILE = 'change-validator-profile'
STATE = 'abci-state-fln'
WRITERS = ['write-trades','write-fills','write-raw-book-diffs','write-order-statuses',
           'write-misc-events','write-hip3-oracle-updates','write-system-and-core-writer-actions']
SWITCHES = WRITERS+['disable-output-file-buffering','batch-by-block','stream-with-block-info',
                    'serve-evm-rpc','serve-info']
STYLE = 'replica-cmds-style'
SELECTOR = 'write-user-clearinghouse-states'
SETUP = SWITCHES[:6]+[SELECTOR]+SWITCHES[6:]+[STYLE]
REQUIRED = {
    RUN[0]:[STYLE], RUN[1]:[STYLE], 'translate-abci-state':['in-fln','out-fln'],
    'send-signed-action':['action'], 'delegate':['validator','wei'], 'staking-deposit':['wei'],
    'staking-withdrawal':['wei'], 'print-address':[], 'send-slack-alert':['msg'],
    'check-reachability':[STATE], 'compute-referrer-states':[STATE,'out-fln'],
    'compute-l4-snapshots':[STATE,'out-fln'], 'approve-non-expiring-agent':[], PROFILE:[STATE],
}
OPTIONAL = {RUN[0]:[SELECTOR],RUN[1]:[SELECTOR],
            PROFILE:['node-ip','name','description','disable-delegations','commission-bps','signer']}
FLAGS = {RUN[0]:SWITCHES,RUN[1]:SWITCHES,'delegate':['undelegate'],
         'compute-l4-snapshots':['include-users','include-trigger-orders'],PROFILE:['unjailed']}
ORDER = {RUN[0]:SETUP,RUN[1]:SETUP,PROFILE:[STATE,*OPTIONAL[PROFILE][:3],'unjailed',*OPTIONAL[PROFILE][3:]]}
ADDRESS_BODY = '5feDA08212' * 4
DEFAULT = {STATE:'state file.ℝ', 'in-fln':'from', 'out-fln':'to', 'action':'{"fixture":7}', 'msg':'hi=🪐',
           'validator':'0x'+ADDRESS_BODY, 'wei':'+92', 'name':'', 'description':'unit test',
           'node-ip':'10.21.32.253', 'disable-delegations':'true', 'commission-bps':'+9',
           'signer':'000'+ADDRESS_BODY, STYLE:'actions', SELECTOR:'1,5'}
TAGS = dict(zip(REQUIRED,[2,3,4,5,6,7,8,9,10,11,12,13,15,1],strict=True))


def normal(name,full=True):
    return {k:DEFAULT[k] for k in REQUIRED[name]+(OPTIONAL.get(name,[]) if full else [])}


def commands(machine):
    rows = []
    lookups,locations = {},{}
    rel = machine.image.relative()
    def run(name,values,flags=()):
        out = machine.command(name,values,flags)
        expected = lookups[name]
        if type(out[0]) is str:
            kind,k,addr = out[:3]
            require(kind in ('missing','invalid') and machine.probes[-1]==['value',k],'failure')
            expected = expected[:expected.index(['value',k])+1]
            locations[addr] = machine.image.location(int(addr,16),rel)
        require(machine.probes==expected, f'probes {name} {out}')
        # An absent style after default injection cannot be constructed from argv.
        if name not in RUN or STYLE in values:
            args = [name]+[f'--{k}={v}' for k,v in values.items()]+['--'+k for k in flags]
            rows.append([args,out])
        return out

    for name,keys in REQUIRED.items():
        flags = FLAGS.get(name,[])
        lookups[name] = [['presence' if k in flags else 'value', k] for k in ORDER.get(name,keys+flags)]
        require(run(name,normal(name),flags)[0]==TAGS[name],name)
        require(machine.command(name,normal(name),flags,False)==[16] and not machine.probes,'null child')
        for key in keys:
            base = normal(name)
            base.pop(key)
            require(run(name,base,flags)[:2]==['missing',key],'required')
            if key not in (STYLE,'wei','validator'):
                require(run(name,normal(name)|{key:''})[0]==TAGS[name],'owned empty')

    for mask in range(128):
        values = {k:DEFAULT[k] for i,k in enumerate(OPTIONAL[PROFILE]) if mask&(1<<i)}
        fields = run(PROFILE,normal(PROFILE,False)|values,['unjailed'] if mask&64 else [])
        require(fields[0]==int('commission-bps' in values) and fields[5]==mask>>6,'profile')
    for key,items in [('disable-delegations',['false','true','True','TRUE','falsE','0','1','', 'false ']),
                      ('node-ip',['','0.0.0.0','255.255.255.255','01.1.1.1','1.20.3','256.1.1.1',
                                  '10.0.0.2:4001','127.0.0.1 ','::1','0.0.0.01','8.8.8.8']),
                      ('name',['node α','abc=cde']),('description',['','\n\n'])]:
        for value in items:
            run(PROFILE,normal(PROFILE)|{key:value})
    for i in range(4):
        run('compute-l4-snapshots',normal('compute-l4-snapshots'),
            [k for bit,k in enumerate(FLAGS['compute-l4-snapshots']) if i&(1<<bit)])
    for name in RUN:
        for i,key in enumerate(SWITCHES):
            out = run(name,normal(name,False),[key])
            require(out[2:-1]==[int(i==j) for j in range(12)],'switch offset')
        for style in ['actions','actions-and-responses','recent-actions','','Actions','actions ']:
            run(name,{STYLE:style,SELECTOR:''})
    for name in ('delegate','staking-deposit','staking-withdrawal',PROFILE):
        key = 'commission-bps' if name==PROFILE else 'wei'
        for value in ['0','+0','9','+42','0009','9'*16,'9'*17,'0'*80+'123',str(2**64-1),str(2**64),
                      '18446744073709551616x','1844674407370955162x','9'*50,'1.0','','+','-','-1',
                      '+-1','x',' 2','4 ','1\n','0x42','４']:
            out = run(name,normal(name)|{key:value})
            if out[0]=='invalid':
                code = 0 if not value else 2 if value in (str(2**64),'18446744073709551616x','9'*50) else 1
                require(out[3]==code,'number error kind')
    for name,key in [('delegate','validator'),(PROFILE,'signer')]:
        body = ADDRESS_BODY
        for value in ['',body[:39],body,body.lower(),body.upper(),'0x'+body,'0X'+body,'1'+body,
                      '0'*100+body,'0x0000'+body,'0'*40,'0'*41,'0x'+'F'*40,'0x'+'f'*41,
                      '0x0x'+body,'00x'+body,'é'+body[1:], '🚀'+body, 'é'+body, '0x'+'μ'*20,
                      ' '+body,body+' ',body[:-2]+'  ',body[:-1]+'g',body[:-1]+'\n']:
            run(name,normal(name)|{key:value})
        # Every printable ASCII byte in both nibbles and the extra padding byte.
        for pos in (-1,0,1):
            for code in range(32,127):
                c = chr(code)
                text = c+body if pos<0 else body[:pos]+c+body[pos+1:]
                result = machine.command(name,normal(name)|{key:text})
                ok = c=='0' if pos<0 else c in '0123456789abcdefABCDEF'
                require((result[0]==TAGS[name])==ok,'address grammar')
                if ok:
                    require(result[1 if name=='delegate' else -1]==text[-40:].lower(),'nibbles')
    bad = run('delegate',{'validator':'g','wei':'+'})
    require(bad[:2]==['invalid','validator'],'validator before amount')
    for key in ['node-ip','disable-delegations','commission-bps','signer']:
        invalid = OPTIONAL[PROFILE][OPTIONAL[PROFILE].index(key):]
        require(run(PROFILE,normal(PROFILE)|dict.fromkeys(invalid,'X'))[:2]==['invalid',key],'precedence')
    raw = ''.join(json.dumps(row,separators=(',',':'),ensure_ascii=False, sort_keys=True)+'\n' for row in rows).encode()
    pin('payloads.jsonl',raw)
    return dict(lookups=lookups,locations=locations,rows=len(rows),payloads_sha256=sha256(raw).hexdigest(),
                outcomes=dict(Counter(str(row[1][0]) for row in rows)),ascii_probes=2*3*95)


def names(machine):
    count = 0
    def miss(data):
        require(machine.command(data)==[16] and not machine.probes,'name dispatch')
    for n in range(64):
        miss(b'x'*n)
    for name in REQUIRED:
        raw = name.encode()
        for i,b in enumerate(raw):
            for bit in range(8):
                miss(raw[:i]+bytes([b^(1<<bit)])+raw[i+1:])
                count += 1
    return dict(lengths=64,bit_flips=count,null_children=len(REQUIRED))


def controls(im,machine):
    changes = {}
    # Use compatible payload reads in the mutated decoder to isolate tag changes.
    for addr,old,new in [(0x5654df7,11,5),(0x5654e56,9,15),(0x5654f75,13,12),(0x56550e4,2,3),
                         (0x565511c,15,9),(0x56551cc,5,10),(0x56551ef,3,2),(0x56552d5,8,7),
                         (0x56554a9,7,8),(0x56555b1,10,11),(0x5655689,6,7),(0x56556e6,4,12),
                         (0x5655701,12,4)]:
        name = next(k for k,v in TAGS.items() if v==old)
        changes[addr+3] = (old,new,name)
    changes.update({
        0x5655813:(0x74,0x75,PROFILE), 0x56558b0:(1,0,PROFILE),
        0x5655301:(43,45,'staking-deposit'), 0x56553fa:(43,45,'delegate'),
        0x5655895:(43,45,PROFILE), 0x5655e0f:(43,45,'staking-withdrawal'),
        0x150d669:(0x30,0x31,'delegate'), 0x150d6a5:(0x30,0x31,PROFILE),
    })
    rows = {}
    for pc,(old,new,name) in changes.items():
        require(im.blob[im.offset(pc)]==old,hex(pc))
        args = name,normal(name),FLAGS.get(name,[])
        before = machine.command(*args)
        after = Commands(im,{pc:new}).command(*args)
        require(before!=after, f'unchanged {pc:#x}')
        rows[hex(pc)] = [old,new,name,before,after]
    return rows


def pin(name,data):
    path = HERE/name
    if sys.argv[1:]==['--write']:
        path.write_bytes(data)
    require(path.read_bytes()==data,name)


def evidence(im):
    rel = im.relative()
    require(all(rel[k]==v for k,v in SLOTS.items()),'GOT')
    machine = Commands(im)
    tests = commands(machine)
    negative = names(machine)
    mutations = controls(im,machine)
    fdes = {}
    for a in sorted({COMMAND,*machine.real,VALUE,FLAG}):
        _,b = im.exact_fde(a)
        digest = sha256(machine.read_code(a,b-a)).hexdigest()
        fdes[hex(a)] = dict(end=hex(b),size=b-a,file_offset=im.offset(a),
                            sha256=digest,visited=sum(a<=p<b for p in machine.seen))
    require(sum(r['visited'] for r in fdes.values())==len(machine.seen),'unbound pc')
    require(all(fdes[hex(i)]['visited'] for i in machine.real),'uncovered helper')
    return dict(target_sha256=x.SHA256,fdes=fdes,slots={hex(k):hex(v) for k,v in SLOTS.items()},
                table=machine.read_code(0x928884,19*4).hex(),cases=tests,negative=negative,
                controls=mutations,steps=machine.steps,visited=len(machine.seen))


if __name__=='__main__':
    result = evidence(x.load_image())
    pin('records.json',(json.dumps(result,indent=2, sort_keys=True)+'\n').encode())
    print(x.SHA256,result['cases']['rows'],result['cases']['outcomes'])
    print(result['negative'],'address probes',result['cases']['ascii_probes'])
    print('controls',len(result['controls']),'steps',result['steps'],'visited',result['visited'])

