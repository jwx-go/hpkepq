package hpkepq_test

import (
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/jwx-go/hpkepq/v4"
)

// Example encrypts to a public JWK and decrypts with the private key, using
// HPKE-9-KE (MLKEM768-X25519).
func Example() {
	sk, err := hpkepq.GenerateKey(hpkepq.HPKE9KE())
	if err != nil {
		fmt.Printf("failed to generate key: %s\n", err)
		return
	}

	// The public JWK is what a sender needs. Its "alg" member names the
	// algorithm.
	public, err := jwk.Import[jwk.Key](sk.PublicKey())
	if err != nil {
		fmt.Printf("failed to import public key: %s\n", err)
		return
	}

	encrypted, err := jwe.Encrypt([]byte("hello, world"), jwe.WithKey(hpkepq.HPKE9KE(), public))
	if err != nil {
		fmt.Printf("failed to encrypt: %s\n", err)
		return
	}

	decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(hpkepq.HPKE9KE(), sk))
	if err != nil {
		fmt.Printf("failed to decrypt: %s\n", err)
		return
	}

	fmt.Printf("%s\n", decrypted)
	// Output: hello, world
}
