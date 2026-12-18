"""Register each distinct tracker FDE once, sharing a single object body."""
from tracker import HERE, LEFT, RIGHT, sys
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-margin-closure'))
from register import register

if __name__=='__main__':
    register(HERE,{a:'SubAccountTracker MessagePack visit_seq over copied bytes'
                   for a in (LEFT,RIGHT)},
             'node115-l1-tracker-bytes-','vaults','vendored-crates','rmp-serde','dep-vendored-crates-06')
