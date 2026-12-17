"""Register the two complete JSON writers, reusing the one compiled body."""
from states import HERE, LEFT, RIGHT, sys
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-margin-closure'))
from register import register

if __name__=='__main__':
    register(HERE,{a:'VaultUserState pretty JSON Serialize with signed n and two times'
                   for a in (LEFT,RIGHT)},
             'node115-l1-user-state-','vaults','vendored-crates','serde_json','dep-vendored-crates-06')
