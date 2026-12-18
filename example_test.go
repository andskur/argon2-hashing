package argon2_test

import (
	"fmt"
	"log"

	"github.com/andskur/argon2-hashing"
)

func ExampleNewHash() {
	hash, err := argon2.NewHash("correct horse battery staple", argon2.RecommendedTime, argon2.RecommendedMemory)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(hash)
}

func ExampleCheck() {
	hash := "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	if err := argon2.Check(hash, "password"); err != nil {
		log.Fatal(err)
	}
	fmt.Println("password verified")
	// Output:
	// password verified
}

func ExampleNeedsRehash() {
	// Stored hash generated with lower parameters (m=65536, t=2, p=1).
	stored := "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	password := "password"

	if err := argon2.Check(stored, password); err != nil {
		log.Fatal(err)
	}

	rehash, err := argon2.NeedsRehash(stored, argon2.RecommendedTime, argon2.RecommendedMemory)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("stored needs rehash:", rehash)

	if rehash {
		fresh, err := argon2.NewHash(password, argon2.RecommendedTime, argon2.RecommendedMemory)
		if err != nil {
			log.Fatal(err)
		}
		stillStale, err := argon2.NeedsRehash(fresh, argon2.RecommendedTime, argon2.RecommendedMemory)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("fresh needs rehash:", stillStale)
	}
	// Output:
	// stored needs rehash: true
	// fresh needs rehash: false
}
