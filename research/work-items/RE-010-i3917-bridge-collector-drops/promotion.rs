    type F = Votes<Digest, NoVoter, ()>;
    black_box(std::ptr::drop_in_place::<[Row]> as *const ());
    black_box(std::ptr::drop_in_place::<L1Map<Digest, F>> as *const ());
    black_box(std::ptr::drop_in_place::<L1Map<Payload, F>> as *const ());
    black_box(record as *const ());
    black_box(drain as *const ());
    black_box(promote as *const ());
}
