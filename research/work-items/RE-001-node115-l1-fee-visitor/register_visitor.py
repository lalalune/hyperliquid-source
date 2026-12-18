"""Register the fee state visitor in fp-fees through the shared census registrar."""
from visitor import A, HERE, ROOT, sys
sys.path.insert(0,str(ROOT/'research/work-items/RE-001-node115-l1-margin-closure'))
from register import register

if __name__=='__main__':
    register(HERE,{A:'FeeTracker user state MessagePack visit_seq over copied bytes'},
             'node115-l1-fee-visitor-','fees','vendored-crates','rmp-serde','dep-vendored-crates-05')
