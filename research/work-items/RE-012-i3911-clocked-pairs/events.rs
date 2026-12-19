// Specialize the clocked consensus record probe at the two 24-byte inputs.
clocked!(query, EventRange, (Label, &'static Query));
clocked!(verified, Verified, (Label, NodeIp));

const _: () = {
    assert!(size_of::<EventRange>() == 24 && size_of::<Verified>() == 24);
    assert!(size_of::<Query>() == 40 && size_of::<NodeIp>() == 4);
};
