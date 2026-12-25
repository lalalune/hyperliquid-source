#[inline]
pub fn group<const N: usize>(out: &mut Node, parts: [&[&dyn Visit]; N]) -> Result<(), Error> {
    let Node::Children(slots) = out else {
        return Err(Error::NotChildren);
    };
    let slots: &mut [Option<Node>; N] = slots
        .as_mut_slice()
        .try_into()
        .map_err(|_| Error::ChildCount)?;
    slots.iter_mut().zip(parts).try_for_each(|(slot, part)| {
        part.iter()
            .try_for_each(|item| item.visit(slot.get_or_insert_with(|| item.children())))?;
        Ok(())
    })
}
