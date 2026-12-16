#!/usr/bin/env python3
"""Build real Rust composition and compare frozen Node115 scalar-record prefix-state cases."""
import argparse, hashlib, importlib.util, json, os, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
C=ROOT/'src/node115-gossip-response-record'
D=ROOT/'research/imported/node115-reader-45e91f8499f1a78460407d235f580c1625f44d1a'
import gossip_response_record as oracle

def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_path(C, "c")
    _exact_path(D, "d")
    _exact_path(ROOT, "root")

def digest(raw):
    _exact_image_data(raw, "raw")
    return hashlib.sha256(raw).hexdigest()
def main():
 _exact_tables()
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--rustc',required=True,type=Path);p.add_argument('--linker',type=Path)
 p.add_argument('--output',required=True,type=Path);p.add_argument('--binary',type=Path,default=ROOT/'artifacts/node/115/hl-node')
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 calls=[]
 def run(args,name,input=None,ok=True):
  print('$ '+name,flush=True)
  q=subprocess.run(list(map(str,args)),input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=ROOT,timeout=120)
  (a.output/(name+'.stdout')).write_bytes(q.stdout);(a.output/(name+'.stderr')).write_bytes(q.stderr)
  calls.append({'command':list(map(str,args)),'label':name,'exitCode':q.returncode,'stdoutSHA256':digest(q.stdout),'stderrSHA256':digest(q.stderr)})
  if ok and q.returncode: raise RuntimeError(name+': '+q.stderr.decode(errors='replace'))
  return q
 target=a.binary.read_bytes();frozen=oracle.validate(a.binary)
 rows=[line.split('\t') for line in (C/'cases.tsv').read_text().splitlines()]
 inputs=(''.join('\t'.join(r[:4])+'\n' for r in rows)).encode()
 expected=(''.join(r[4]+'\n' for r in rows)).encode()
 version=run([a.rustc,'--version','--verbose'],'rustc-version').stdout.decode()
 common=['--edition=2024','-Dwarnings']
 link=[] if a.linker is None else ['-Clinker='+str(a.linker),'-Clinker-flavor=ld.lld','-Clink-self-contained=yes']
 results=[]
 for opt in (0,3):
  folder=a.output/('opt'+str(opt));folder.mkdir()
  dep=folder/'libnode115_u64_reader_state.rlib';lib=folder/'libnode115_gossip_response_record.rlib'
  flags=common+['-Copt-level='+str(opt)]
  run([a.rustc,D/'lib.rs','--crate-name','node115_u64_reader_state','--crate-type=rlib',*flags,'-o',dep],f'dep-opt{opt}')
  ext=['--extern','node115_u64_reader_state='+str(dep),'-L','dependency='+str(folder)]
  run([a.rustc,C/'lib.rs','--crate-name','node115_gossip_response_record','--crate-type=rlib',*flags,*ext,'-o',lib],f'lib-opt{opt}')
  exe=folder/('probe.exe' if os.name=='nt' else 'probe')
  run([a.rustc,C/'probe.rs',*flags,*link,*ext,'--extern','node115_gossip_response_record='+str(lib),'-o',exe],f'probe-build-opt{opt}')
  output=run([exe],f'probe-opt{opt}',inputs).stdout
  if output!=expected:
   actual=output.decode().splitlines();wanted=expected.decode().splitlines()
   mismatch=[{'row':i,'input':rows[i][:4],'expected':e,'actual':v} for i,(e,v) in enumerate(zip(wanted,actual)) if e!=v]
   (a.output/'mismatches.json').write_bytes((json.dumps(mismatch[:20],indent=2)+'\n').encode())
   raise AssertionError('frozen corpus mismatch')
  assert run([exe],f'probe-repeat-opt{opt}',inputs).stdout==output
  test=folder/'tests.exe'
  run([a.rustc,C/'lib.rs','--test',*flags,*link,*ext,'-o',test],f'test-build-opt{opt}')
  run([test,'--test-threads=1'],f'unit-tests-opt{opt}')
  repeatdir=folder/'repeat';repeatdir.mkdir();repeat=repeatdir/'libnode115_gossip_response_record.rlib'
  run([a.rustc,C/'lib.rs','--crate-name','node115_gossip_response_record','--crate-type=rlib',*flags,*ext,'-o',repeat],f'lib-repeat-opt{opt}')
  assert lib.read_bytes()==repeat.read_bytes(),'nonreproducible library'
  results.append({'optLevel':opt,'caseCount':len(rows),'matching':True,'repeatEqual':True,'libraryRepeatBytesEqual':True,'unitTests':7,'outputSHA256':digest(output),'librarySHA256':digest(lib.read_bytes())})
 # Compile mutations only in ignored output storage. Never alter licensed input.
 raw=(C/'lib.rs').read_text()
 seqstart=raw.index('fn read_fields(');seqend=raw.index('\n}\n',seqstart)+3
 sequential=raw[seqstart:seqend];precharged=sequential[:sequential.index('{')+1]+'\n    reader.read_four()\n}\n'
 badstart=raw.index('found => Outcome {');badend=raw.index('\n        },',badstart)+len('\n        },')
 invalid=raw[badstart:badend]
 mutations={
  'precharged-four':(sequential,precharged),
  'swap-first-two':('    Ok(fields)\n}','    Ok([fields[1], fields[0], fields[2], fields[3]])\n}'),
  'flag-charge-two':('charged.checked_add(1)','charged.checked_add(2)'),
  'invalid-keeps-marker':(invalid,invalid.replace('remaining: rest','remaining')),
  'some-marker-two':('1 => {','2 => {'),
 }
 mutants=[];folder=a.output/'opt0'
 dep=folder/'libnode115_u64_reader_state.rlib'
 ext=['--extern','node115_u64_reader_state='+str(dep),'-L','dependency='+str(folder)]
 for label,(old,new) in mutations.items():
  assert raw.count(old)==1
  f=a.output/(label+'.rs');f.write_bytes(raw.replace(old,new).encode());lib=a.output/('lib'+label.replace('-','_')+'.rlib')
  run([a.rustc,f,'--crate-name','node115_gossip_response_record','--crate-type=rlib',*common,*ext,'-o',lib],'mutant-lib-'+label)
  exe=a.output/(label+'.exe')
  run([a.rustc,C/'probe.rs',*common,*link,*ext,'--extern','node115_gossip_response_record='+str(lib),'-o',exe],'mutant-probe-'+label)
  actual=run([exe],'mutant-run-'+label,inputs).stdout.decode().splitlines();wanted=expected.decode().splitlines()
  differences=[i for i,(x,y) in enumerate(zip(actual,wanted)) if x!=y]
  assert differences,label+' not killed'
  i=differences[0];mutants.append({'mutation':label,'differingRows':len(differences),'firstInput':rows[i][:4],'expected':wanted[i],'mutated':actual[i]})
 # Native-byte controls are below authentication only for corruption testing.
 # No modified image is executed, emulated, or admitted by production validation.
 controls=[];secs=oracle.sections(target)
 for label,va,value in [('flag-limit-ja',0x5aabde7,0x87),('some-marker-two',0x5aabe24,2)]:
  offset=oracle.read(target,secs,va,1)[0];changed=bytearray(target);changed[offset]=value
  try: oracle.analyze(changed)
  except ValueError: rejected=True
  else: rejected=False
  assert rejected
  params=oracle.parameters(changed);baseparams=oracle.parameters(target)
  witnesses=[]
  for mode,count,limit,source in oracle.cases():
   x=oracle.relation(source,mode==1,count,limit,baseparams);y=oracle.relation(source,mode==1,count,limit,params)
   if x!=y:
    witnesses.append({'mode':mode,'charged':count,'limit':limit,'inputHex':source.hex(),'original':x,'corrupted':y});break
  assert witnesses
  controls.append({'label':label,'imageVA':hex(va),'productionAuthenticationRejected':rejected,'witness':witnesses[0]})
 linux=[]
 if 'x86_64-unknown-linux-gnu' in run([a.rustc,'--print','target-list'],'target-list').stdout.decode():
  for opt in (0,3):
   folder=a.output/('linux-opt'+str(opt));folder.mkdir();dep=folder/'libnode115_u64_reader_state.rlib';lib=folder/'libnode115_gossip_response_record.rlib'
   flags=common+['--target','x86_64-unknown-linux-gnu','-Copt-level='+str(opt)]
   run([a.rustc,D/'lib.rs','--crate-name','node115_u64_reader_state','--crate-type=rlib',*flags,'-o',dep],f'linux-dep-opt{opt}')
   run([a.rustc,C/'lib.rs','--crate-name','node115_gossip_response_record','--crate-type=rlib',*flags,'--extern','node115_u64_reader_state='+str(dep),'-o',lib],f'linux-lib-opt{opt}')
   linux.append({'target':'x86_64-unknown-linux-gnu','optLevel':opt,'rlibSHA256':digest(lib.read_bytes()),'executed':False})
 result={'status':'PASS','target':oracle.SHA,'rustc':version,'compilerSHA256':digest(a.rustc.read_bytes()),'linkerSHA256':digest(a.linker.read_bytes()) if a.linker else None,'frozen':frozen,'sourceSHA256':digest((C/'lib.rs').read_bytes()),'dependencySHA256':digest((D/'lib.rs').read_bytes()),'dependencyCommit':'45e91f8499f1a78460407d235f580c1625f44d1a','dependencyNewReconstructionCredit':False,'profiles':results,'compiledMutants':mutants,'nativeCorruptionControls':controls,'linuxLibraryBuilds':linux,'commands':calls,'captureExecution':False,'targetMachineCodeEquivalence':'unmeasured; logical relation only, no registered byte credit'}
 (a.output/'RESULT.json').write_bytes((json.dumps(result,indent=2)+'\n').encode());print(json.dumps({'status':'PASS','cases':len(rows),'profiles':2,'compiledMutants':len(mutants),'nativeControls':len(controls)}),flush=True)
if __name__=='__main__': main()
