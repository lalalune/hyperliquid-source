"""Register the two action-wire serializers and their three rmp-serde specializations."""
import sys
from verify import HERE, BORROW, OWN, SEQ_REF, SEQ_VEC, EXPIRY

sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-margin-closure'))
from register import register

LABELS = {
    BORROW: 'Envelope Serialize via borrowed Vec writer',
    OWN: 'Envelope Serialize via owned Vec writer',
    SEQ_REF: 'rmp-serde 1.3.0 collect_seq over signed envelopes via borrowed Vec',
    SEQ_VEC: 'rmp-serde 1.3.0 collect_seq over signed envelopes via owned Vec',
    EXPIRY: 'rmp-serde 1.3.0 serialize_field for expiresAfter via owned Vec',
}

if __name__ == '__main__':
    register(HERE, LABELS, 'node115-l1-envelope-', 'action-wire', 'vendored-crates',
             'rmp-serde 1.3.0 monomorphization', 'dep-vendored-crates-06')
