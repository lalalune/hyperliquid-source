"""Register only the inlined Vault decoder with its own source bytes."""
from twin import HERE, START, sys
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-margin-closure'))
from register import register

if __name__=='__main__':
    register(HERE,{START:'Vault MessagePack decoder with required lockup_duration, inlined map and sequence visitors'},
             'node115-l1-vault-twin-','vaults','vendored-crates','serde','dep-vendored-crates-06')
