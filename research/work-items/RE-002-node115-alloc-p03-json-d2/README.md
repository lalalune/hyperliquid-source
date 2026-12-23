# RE-002-node115-alloc-p03-json-d2: DedupSortedIter::next 0x266a460

Status: **1 window / 731 B matches #115 outside its relocation fields** (707 bytes raw-equal; 6 masked operands:
1 direct call, 1 GOT function call, 4 GOT external data references, all resolved consistently by the census operand
check). Callee bodies are not compared here.

## What was compiled

harness/ is a copy of RE-001-node115-foundation-seqmap-json-visitors/harness (Rust 1.95.0, ThinLTO, 16 codegen
units, --offline --locked). Only harness/l/src/lib.rs differs: four lines at the end of exercise_all
(variant d2 of rust-alloc-p02's variant sweep of that harness, found by the rust-alloc lead's object sweep):

    use_it::<L1Map<User, (L1Map<User, [u64; 9]>, [u64; 24])>>(b);
    walk::<User, (L1Map<User, [u64; 9]>, [u64; 24])>(std::hint::black_box(Default::default()));
    use_it::<L1Map<User, [u64; 9]>>(b);
    walk::<User, [u64; 9]>(std::hint::black_box(Default::default()));

## Observation and inference

- Observation: the post-ThinLTO DedupSortedIter<K, V, I>::next body of this build equals the complete node
  FDE 0x266a460..0x266a73b outside its relocation fields (census.json, offline.log). It is the only uncovered
  node function this build adds; every other equal function is already registered (not_selected in census.json).
- Two clean builds give the same objects (offline.log).
- Inference: the node instantiates the same library code for a key and value with these layouts. The type arguments
  User and (L1Map<User, [u64; 9]>, [u64; 24]) are layout stand-ins; earlier notes tie the callers to alt_state_decode
  serde trackers, but the real value type is not recovered here. The window is tagged component foundation,
  dependency rust-alloc (upstream library code), by the census attribution rule.

## Reproduce

    bash research/work-items/RE-002-node115-alloc-p03-json-d2/build.sh BUILD
    python3 research/work-items/RE-010-alt-trading-state-json-decoders/census.py --packet research/work-items/RE-002-node115-alloc-p03-json-d2 --write BUILD/objects
    python3 research/work-items/RE-010-alt-trading-state-json-decoders/census.py --packet research/work-items/RE-002-node115-alloc-p03-json-d2 --verify --rebuild BUILD2/objects
