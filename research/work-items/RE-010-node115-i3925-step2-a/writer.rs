// MIT. Included in the separate boundary crate for the action 31 experiment.
pub type Address = [u8; 20];
pub type Rows = indexmap::IndexMap<Address, Vec<Row>>;

#[repr(C)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    pub name: String,
    pub child: Address,
    pub master: Address,
}

#[inline(never)]
pub fn sub(rows: &mut Rows, sender: &Address, act: Sub) -> Result<(), ActionError> {
    use ActionError::*;
    if let Some(label) = &act.name {
        if label.len() > 100 {
            return Err(TooLong);
        }
        if !(1..=16).contains(&label.len()) {
            return Err(InvalidLabel);
        }
        let lower = label.to_lowercase();
        if let Some(group) = rows.get(sender) {
            if group.iter().any(|row| row.name.to_lowercase() == lower) {
                return Err(DuplicateLabel);
            }
        }
    }
    let Some(group) = rows.get_mut(sender) else {
        return Err(NoChild(*sender, act.child));
    };
    if let Some(row) = group.iter_mut().find(|row| row.child == act.child) {
        if let Some(label) = act.name {
            row.name = label;
        }
        return Ok(());
    }
    Err(NoChild(*sender, act.child))
}
