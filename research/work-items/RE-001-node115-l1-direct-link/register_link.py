"""Use the L1 packet's census registration for the direct dispatch body only."""
import sys
from check_link import HERE, START

sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-margin-closure'))
from register import register

if __name__=='__main__':
    labels = {START:'Direct linked-user check and insertion into the state set'}
    register(HERE,labels,'node115-l1-direct-link-','action-dispatch',
             'rust-alloc','rustc 1.95.0 alloc monomorphization','dep-rust-alloc-02')
