"""Register the two independent writer bodies only."""
from writers import HERE, VEC, FALL, sys
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-margin-closure'))
from register import register

if __name__=='__main__':
    register(HERE,{VEC:'SubAccount RMP Vec writer with Address newtype calls',
                   FALL:'SubAccount RMP FallibleWriter with Address newtype calls'},
             'node115-l1-subaccount-writers-','vaults','vendored-crates','serde','dep-vendored-crates-06')
