
cleanup_block_by_hash
0x29e6c60 80bf6001000003       cmp byte ptr [rdi + 0x160], 3
0x29e6c67 751b                 jne 0x29e6c84
0x29e6c69 80bf4a01000003       cmp byte ptr [rdi + 0x14a], 3
0x29e6c70 7512                 jne 0x29e6c84
0x29e6c72 80bf3101000003       cmp byte ptr [rdi + 0x131], 3
0x29e6c79 7509                 jne 0x29e6c84
0x29e6c7b 4883c760             add rdi, 0x60
0x29e6c7f e90c000000           jmp 0x29e6c90
0x29e6c84 c3                   ret 

cleanup_transaction_by_hash
0x29e6db0 80bf7001000003       cmp byte ptr [rdi + 0x170], 3
0x29e6db7 751b                 jne 0x29e6dd4
0x29e6db9 80bf3901000003       cmp byte ptr [rdi + 0x139], 3
0x29e6dc0 7512                 jne 0x29e6dd4
0x29e6dc2 80bf2101000003       cmp byte ptr [rdi + 0x121], 3
0x29e6dc9 7509                 jne 0x29e6dd4
0x29e6dcb 4883c750             add rdi, 0x50
0x29e6dcf e9bcfeffff           jmp 0x29e6c90
0x29e6dd4 c3                   ret 

cleanup_count_by_hash
0x29e7470 80bf6001000003       cmp byte ptr [rdi + 0x160], 3
0x29e7477 751b                 jne 0x29e7494
0x29e7479 80bf4901000003       cmp byte ptr [rdi + 0x149], 3
0x29e7480 7512                 jne 0x29e7494
0x29e7482 80bf3101000003       cmp byte ptr [rdi + 0x131], 3
0x29e7489 7509                 jne 0x29e7494
0x29e748b 4883c760             add rdi, 0x60
0x29e748f e9fcf7ffff           jmp 0x29e6c90
0x29e7494 c3                   ret 

cleanup_indexed_by_hash
0x29e7640 80bf7801000003       cmp byte ptr [rdi + 0x178], 3
0x29e7647 751b                 jne 0x29e7664
0x29e7649 80bf3901000003       cmp byte ptr [rdi + 0x139], 3
0x29e7650 7512                 jne 0x29e7664
0x29e7652 80bf2101000003       cmp byte ptr [rdi + 0x121], 3
0x29e7659 7509                 jne 0x29e7664
0x29e765b 4883c750             add rdi, 0x50
0x29e765f e92cf6ffff           jmp 0x29e6c90
0x29e7664 c3                   ret 
