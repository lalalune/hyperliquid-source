        let Some(sub_accounts) = self.master_to_sub_accounts.get_mut(master) else {
            return Err(L1Err::SubAccountNotFound {
                user: *master,
                sub_account_user: action.sub_account_user,
            });
        };
        if let Some(sub_account) = sub_accounts
            .iter_mut()
            .find(|s| s.sub_account_user == action.sub_account_user)
        {
            if let Some(name) = action.name {
                sub_account.name =
                    hl_i3925_b1_base::check_len(name, 100, || L1Err::NameTooLong)?;
            }
            return Ok(());
        }
        Err(L1Err::SubAccountNotFound {
            user: *master,
            sub_account_user: action.sub_account_user,
        })
