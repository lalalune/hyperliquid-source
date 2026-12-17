"""Require the wire fixtures to reject independent implementation mistakes."""
from pathlib import Path
import subprocess
P=Path(__file__).resolve().parent
ROOT=Path.cwd()
OUT=ROOT/'work/worker06/index-encode/mutations'
OUT.mkdir(parents=True,exist_ok=True)
source=(ROOT/'src/node115-db/src/block_reader/index_value.rs').read_text()
harness=(P/'checks.rs').read_text()
changes={
 'delta-add':('wrapping_sub(previous.size)','wrapping_add(previous.size)'),
 'logical-sign':('((difference as i64 >> 63) as u64)','(difference >> 63)'),
 'zigzag-shift':('difference.wrapping_shl(1)','difference.wrapping_shl(2)'),
 'omit-key-length':('encode_varint64(key.len() as u32 as u64, output);',''),
 'encode-current-offset':('encode_varint64(zigzag, output);','encode_varint64(self.handle.offset, output);'),
}
for name,(old,new) in changes.items():
 assert old in source
 altered=OUT/(name+'.rs'); altered.write_text(source.replace(old,new,1))
 probe=OUT/(name+'-test.rs')
 probe.write_text(harness.replace('../../../src/node115-db/src/block_reader/index_value.rs',str(altered)))
 exe=OUT/name
 command=['rustc','--crate-name','index_mutation','--edition=2024','--test',str(probe),
          '--extern','node115_block_handle_codec='+str(ROOT/'work/worker06/index-encode/libnode115_block_handle_codec.rlib'),'-o',str(exe)]
 built=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
 assert built.returncode==0, built.stdout
 tested=subprocess.run([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
 (OUT/(name+'.log')).write_text(tested.stdout)
 assert tested.returncode!=0, 'mutation unexpectedly passed: '+name
 print('REJECTED',name)
