package hpkepq

import (
	"crypto/hpke"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe/jwebb"
)

var (
	_ jwebb.HPKEKeyEncrypter = (*PublicKey)(nil)
	_ jwebb.HPKEKeyDecrypter = (*PrivateKey)(nil)
)

const redactedPrivateKey = "hpkepq.PrivateKey{redacted}"

// PublicKey is a public key for one of the algorithms in this package. Pass
// it to jwe.WithKey to encrypt, or to jwk.Import to obtain an AKP JWK.
//
// Create a PublicKey with NewPublicKey or PrivateKey.PublicKey. The zero
// value is not usable.
type PublicKey struct {
	alg jwa.KeyEncryptionAlgorithm
	key hpke.PublicKey
}

// PrivateKey is a private key for one of the algorithms in this package.
// Pass it to jwe.WithKey to decrypt, or to jwk.Import to obtain an AKP JWK.
//
// Create a PrivateKey with GenerateKey or NewPrivateKey. The zero value is
// not usable.
type PrivateKey struct {
	alg jwa.KeyEncryptionAlgorithm
	key hpke.PrivateKey
}

// GenerateKey creates a new key pair for alg.
func GenerateKey(alg jwa.KeyEncryptionAlgorithm) (*PrivateKey, error) {
	kem, err := kemFor(alg.String())
	if err != nil {
		return nil, err
	}
	key, err := kem.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("hpkepq: generate %s key: %w", alg, err)
	}
	return &PrivateKey{alg: alg, key: key}, nil
}

// NewPublicKey parses a public key for alg from the bytes stored in the
// "pub" member of an AKP JWK.
func NewPublicKey(alg jwa.KeyEncryptionAlgorithm, pub []byte) (*PublicKey, error) {
	kem, err := kemFor(alg.String())
	if err != nil {
		return nil, err
	}
	key, err := kem.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("hpkepq: parse %s public key: %w", alg, err)
	}
	return &PublicKey{alg: alg, key: key}, nil
}

// NewPrivateKey parses a private key for alg from the bytes stored in the
// "priv" member of an AKP JWK. That is a 64-byte seed for HPKE-12-KE and
// HPKE-13-KE, and a 32-byte seed for the other algorithms.
func NewPrivateKey(alg jwa.KeyEncryptionAlgorithm, priv []byte) (*PrivateKey, error) {
	kem, err := kemFor(alg.String())
	if err != nil {
		return nil, err
	}
	key, err := kem.NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("hpkepq: parse %s private key: %w", alg, err)
	}
	return &PrivateKey{alg: alg, key: key}, nil
}

// Algorithm returns the algorithm this key was created for.
func (pk *PublicKey) Algorithm() jwa.KeyEncryptionAlgorithm {
	return pk.alg
}

// Bytes returns the serialized public key, as stored in the "pub" member of
// an AKP JWK.
func (pk *PublicKey) Bytes() []byte {
	return pk.key.Bytes()
}

// EncryptHPKE implements jwebb.HPKEKeyEncrypter. jwe.Encrypt calls it to
// encrypt the content encryption key cek. It returns the encrypted key and
// the encapsulated key that becomes the "ek" header parameter.
//
// It returns ErrAlgorithmMismatch if alg is not the algorithm of this key.
func (pk *PublicKey) EncryptHPKE(cek []byte, alg, calg string) ([]byte, []byte, error) {
	if err := checkAlgorithm(pk.alg, alg); err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(pk.key, hpke.SHAKE256(), hpke.AES256GCM(), keyEncryptionInfo(calg))
	if err != nil {
		return nil, nil, fmt.Errorf("hpkepq: create %s sender: %w", alg, err)
	}
	// The AAD is empty in key encryption mode.
	sealed, err := sender.Seal(nil, cek)
	if err != nil {
		return nil, nil, fmt.Errorf("hpkepq: encrypt content encryption key: %w", err)
	}
	return sealed, enc, nil
}

// Algorithm returns the algorithm this key was created for.
func (sk *PrivateKey) Algorithm() jwa.KeyEncryptionAlgorithm {
	return sk.alg
}

// PublicKey returns the public key of this private key.
func (sk *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{alg: sk.alg, key: sk.key.PublicKey()}
}

// Bytes returns the serialized private key, as stored in the "priv" member
// of an AKP JWK. The returned bytes are secret.
func (sk *PrivateKey) Bytes() ([]byte, error) {
	b, err := sk.key.Bytes()
	if err != nil {
		return nil, fmt.Errorf("hpkepq: serialize private key: %w", err)
	}
	return b, nil
}

// DecryptHPKE implements jwebb.HPKEKeyDecrypter. jwe.Decrypt calls it to
// recover the content encryption key from sealedCEK and the encapsulated key
// enc.
//
// It returns ErrAlgorithmMismatch if alg is not the algorithm of this key.
func (sk *PrivateKey) DecryptHPKE(sealedCEK []byte, alg, calg string, enc []byte) ([]byte, error) {
	if err := checkAlgorithm(sk.alg, alg); err != nil {
		return nil, err
	}
	recipient, err := hpke.NewRecipient(enc, sk.key, hpke.SHAKE256(), hpke.AES256GCM(), keyEncryptionInfo(calg))
	if err != nil {
		return nil, fmt.Errorf("hpkepq: create %s recipient: %w", alg, err)
	}
	cek, err := recipient.Open(nil, sealedCEK)
	if err != nil {
		return nil, fmt.Errorf("hpkepq: decrypt content encryption key: %w", err)
	}
	return cek, nil
}

// String returns a fixed placeholder, so that formatting a PrivateKey does
// not print key material.
func (sk *PrivateKey) String() string {
	return redactedPrivateKey
}

// GoString returns the same placeholder as String for the %#v verb.
func (sk *PrivateKey) GoString() string {
	return redactedPrivateKey
}

func checkAlgorithm(bound jwa.KeyEncryptionAlgorithm, alg string) error {
	if bound.String() != alg {
		return fmt.Errorf("%w: key is for %q, got %q", ErrAlgorithmMismatch, bound, alg)
	}
	return nil
}
