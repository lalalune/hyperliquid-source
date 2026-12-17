from pathlib import Path
import runpy,sys,tempfile
p=Path(__file__).resolve().parents[2]/'RE-008-node115-nested-certificate-decision/gen_digest_corpus.py'
with tempfile.TemporaryDirectory(dir='work') as tmp:
    sys.argv=[str(p),tmp]
    oracle=runpy.run_path(str(p))
hash_bytes=oracle['keccak256']
for i in range(2):
    signer=hash_bytes(bytes(range(64*i,64*i+64)))[12:]
    words=[1<<32,(1<<64)-1,65536,250+i]
    raw=b'Hyperliquid Consensus Payload\x02'+signer+b''.join(map(oracle['varint'],words))
    print(signer.hex(),raw.hex(),hash_bytes(raw).hex())
