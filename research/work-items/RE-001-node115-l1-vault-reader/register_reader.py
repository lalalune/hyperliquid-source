"""Send one complete FDE to the existing census registrar and the vaults shard."""
from reader import HERE, START, sys
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-margin-closure'))
from register import register

if __name__=='__main__':
    register(HERE,{START:'VaultRelationship MessagePack visit_seq over copied bytes, struct variant Parent'},
             'node115-l1-vault-reader-','vaults','vendored-crates','serde','dep-vendored-crates-06')
