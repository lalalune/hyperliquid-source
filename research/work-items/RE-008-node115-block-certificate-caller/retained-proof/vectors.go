// Raw attachment hashes, without the consensus prefix.
package main

import (
	"fmt"
	"golang.org/x/crypto/sha3"
)

func main() {
	for _, n := range []int{0, 135, 136, 137, 272} {
		h := sha3.NewLegacyKeccak256()
		for i := 0; i < n; i++ {
			h.Write([]byte{byte(i)})
		}
		fmt.Printf("%d %x\n", n, h.Sum(nil))
	}
}
