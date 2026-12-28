// Additional instantiations for the batch-31 serializer probe.
#[derive(Serialize)]
pub struct HardQuorumPolicy {
    q: f64,
    i: f64,
}

type Empty<K, V> = VoteTrackerInner<NoopHardQuorumPolicy, K, V, B32, B20, ()>;
type Policy<K, V> = VoteTrackerInner<HardQuorumPolicy, K, V, B32, B20, ()>;

fn main() {
    pin::<HardQuorumPolicy>();
    pin::<Empty<u64, ()>>();
    pin::<Empty<B20, ()>>();
    pin::<Empty<B32, Hash>>();
    pin::<Empty<B32, UserUsd>>();
    pin::<Empty<(), V134>>();
    pin::<Policy<(), ()>>();
    pin::<Policy<u64, Hash>>();
    pin::<Policy<B64, UserUsd>>();
}
