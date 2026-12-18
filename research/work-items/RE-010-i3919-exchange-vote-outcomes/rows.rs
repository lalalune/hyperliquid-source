// MIT. Additional types for the existing vote_clones probe.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct DeploymentRows(pub Vec<SetSubDeployerInput>);

impl Clone for DeploymentRows {
    #[inline(always)]
    fn clone(&self) -> Self {
        let rows = self.0.as_slice();
        // SAFETY: a live slice spans at most isize::MAX bytes.
        unsafe {
            std::hint::assert_unchecked(
                rows.len() <= isize::MAX as usize / size_of::<SetSubDeployerInput>(),
            );
        }
        Self(rows.to_vec())
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Rows<T>(pub Vec<T>);

impl<T: Clone> Clone for Rows<T> {
    #[inline(never)]
    fn clone(&self) -> Self {
        let rows = self.0.as_slice();
        // SAFETY: same allocation invariant. ZST slices need no bound.
        unsafe {
            std::hint::assert_unchecked(
                size_of::<T>() == 0 || rows.len() <= isize::MAX as usize / size_of::<T>(),
            );
        }
        Self(rows.to_vec())
    }
}

const _: () = {
    assert!(size_of::<OutcomeDeployOperation>() == 176);
    assert!(size_of::<SetSubDeployerInput>() == 22);
    assert!(size_of::<NameAndDescription>() == 48);
    assert!(size_of::<TemplateInstance>() == 56);
    assert!(size_of::<Template>() == 152);
};
