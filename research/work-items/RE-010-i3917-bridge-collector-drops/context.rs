// Additional roots for the final-vote withdrawal collector in roots.rs.
    type F = Votes<Digest, NoVoter, ()>;
    black_box(std::ptr::drop_in_place::<[Row]> as *const ());
    black_box(std::ptr::drop_in_place::<L1Map<Digest, F>> as *const ());
    black_box(std::ptr::drop_in_place::<L1Map<Payload, F>> as *const ());
    black_box(record as *const ());
    black_box(drain as *const ());

    // Monomorphizations used only for codegen context.
    macro_rules! storage {
        ($($ty:ty),*) => {$(
            black_box(VecDeque::<$ty>::make_contiguous as *const ());
            #[cfg(vector)]
            black_box(Vec::<$ty>::insert as *const ());
        )*};
    }
    storage!(
        Row, (Digest, F), (Payload, F),
        (Digest, Signature), (Address, Signature), (NoVoter, Signature),
        (Payload, Votes<Digest, Address, ()>),
        (Payload, Votes<Digest, NoVoter, Signature>)
    );
    #[cfg(vector)]
    {
        black_box(Vec::<(Address, ())>::insert as *const ());
        black_box(Vec::<(Digest, ())>::insert as *const ());
    }
    #[cfg(joint)]
    {
        // Mirror the collector across the typed inner and voter rows.
        #[inline(never)]
        fn collect_rows<R>(v: VecDeque<R>) -> Vec<R> {
            v.into_iter().collect()
        }
        black_box(collect_rows::<(Digest, F)> as *const ());
        black_box(collect_rows::<(Payload, F)> as *const ());
        black_box(collect_rows::<(Digest, Signature)> as *const ());
        black_box(collect_rows::<(Address, Signature)> as *const ());
        black_box(collect_rows::<(NoVoter, Signature)> as *const ());
        black_box(collect_rows::<(Payload, Votes<Digest, Address, ()>)> as *const ());
        black_box(collect_rows::<(Payload, Votes<Digest, NoVoter, Signature>)> as *const ());
        black_box(collect_rows::<(Address, ())> as *const ());
        black_box(collect_rows::<(Digest, ())> as *const ());
    }
}
