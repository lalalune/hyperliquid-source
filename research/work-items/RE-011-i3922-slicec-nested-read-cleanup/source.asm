
cleanup_block_by_hash
0x0 80bf6001000003       cmp byte ptr [rdi + 0x160], 3
0x7 751b                 jne 0x24
0x9 80bf4a01000003       cmp byte ptr [rdi + 0x14a], 3
0x10 7512                 jne 0x24
0x12 80bf3101000003       cmp byte ptr [rdi + 0x131], 3
0x19 7509                 jne 0x24
0x1b 4883c760             add rdi, 0x60
0x1f e900000000           jmp 0x24
0x24 c3                   ret 

cleanup_transaction_by_hash
0x0 80bf7001000003       cmp byte ptr [rdi + 0x170], 3
0x7 751b                 jne 0x24
0x9 80bf3901000003       cmp byte ptr [rdi + 0x139], 3
0x10 7512                 jne 0x24
0x12 80bf2101000003       cmp byte ptr [rdi + 0x121], 3
0x19 7509                 jne 0x24
0x1b 4883c750             add rdi, 0x50
0x1f e900000000           jmp 0x24
0x24 c3                   ret 

cleanup_count_by_hash
0x0 80bf6001000003       cmp byte ptr [rdi + 0x160], 3
0x7 751b                 jne 0x24
0x9 80bf4901000003       cmp byte ptr [rdi + 0x149], 3
0x10 7512                 jne 0x24
0x12 80bf3101000003       cmp byte ptr [rdi + 0x131], 3
0x19 7509                 jne 0x24
0x1b 4883c760             add rdi, 0x60
0x1f e900000000           jmp 0x24
0x24 c3                   ret 

cleanup_indexed_by_hash
0x0 80bf7801000003       cmp byte ptr [rdi + 0x178], 3
0x7 751b                 jne 0x24
0x9 80bf3901000003       cmp byte ptr [rdi + 0x139], 3
0x10 7512                 jne 0x24
0x12 80bf2101000003       cmp byte ptr [rdi + 0x121], 3
0x19 7509                 jne 0x24
0x1b 4883c750             add rdi, 0x50
0x1f e900000000           jmp 0x24
0x24 c3                   ret 
