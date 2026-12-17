"""Register the two full StrRead FDEs in fp-vaults."""
from readers import HERE, VAULT, TRACKER, sys
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-margin-closure'))
from register import register

if __name__=='__main__':
    register(HERE,{VAULT:'Vault StrRead JSON decoder with required lockup_duration',
                   TRACKER:'SubAccountTracker StrRead JSON decoder with both SeqMap fields'},
             'node115-l1-vault-json-','vaults','vendored-crates','serde_json','dep-vendored-crates-06')
