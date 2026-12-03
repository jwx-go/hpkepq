package hpkepq

import (
	"crypto/hpke"
	"errors"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe/jwebb"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

// Algorithm identifiers from draft-ietf-jose-hpke-pq-pqt-02, Tables 3 and 4.
// Every algorithm uses SHAKE256 as the HPKE KDF and AES-256-GCM as the HPKE
// AEAD.
const (
	nameHPKE8KE  = "HPKE-8-KE"
	nameHPKE9KE  = "HPKE-9-KE"
	nameHPKE10KE = "HPKE-10-KE"
	nameHPKE12KE = "HPKE-12-KE"
	nameHPKE13KE = "HPKE-13-KE"
)

var (
	algHPKE8KE  = jwa.NewKeyEncryptionAlgorithm(nameHPKE8KE)
	algHPKE9KE  = jwa.NewKeyEncryptionAlgorithm(nameHPKE9KE)
	algHPKE10KE = jwa.NewKeyEncryptionAlgorithm(nameHPKE10KE)
	algHPKE12KE = jwa.NewKeyEncryptionAlgorithm(nameHPKE12KE)
	algHPKE13KE = jwa.NewKeyEncryptionAlgorithm(nameHPKE13KE)
)

// HPKE8KE returns the HPKE-8-KE algorithm, which uses the MLKEM768-P256 KEM.
func HPKE8KE() jwa.KeyEncryptionAlgorithm { return algHPKE8KE }

// HPKE9KE returns the HPKE-9-KE algorithm, which uses the MLKEM768-X25519 KEM.
func HPKE9KE() jwa.KeyEncryptionAlgorithm { return algHPKE9KE }

// HPKE10KE returns the HPKE-10-KE algorithm, which uses the MLKEM1024-P384 KEM.
func HPKE10KE() jwa.KeyEncryptionAlgorithm { return algHPKE10KE }

// HPKE12KE returns the HPKE-12-KE algorithm, which uses the ML-KEM-768 KEM.
func HPKE12KE() jwa.KeyEncryptionAlgorithm { return algHPKE12KE }

// HPKE13KE returns the HPKE-13-KE algorithm, which uses the ML-KEM-1024 KEM.
func HPKE13KE() jwa.KeyEncryptionAlgorithm { return algHPKE13KE }

// ErrUnsupportedAlgorithm is returned for an algorithm that this package
// does not implement.
var ErrUnsupportedAlgorithm = errors.New("hpkepq: unsupported algorithm")

// ErrAlgorithmMismatch is returned when a key is used with an algorithm
// other than the one it was created for.
var ErrAlgorithmMismatch = errors.New("hpkepq: algorithm does not match key")

func kemFor(alg string) (hpke.KEM, error) {
	switch alg {
	case nameHPKE8KE:
		return hpke.MLKEM768P256(), nil
	case nameHPKE9KE:
		return hpke.MLKEM768X25519(), nil
	case nameHPKE10KE:
		return hpke.MLKEM1024P384(), nil
	case nameHPKE12KE:
		return hpke.MLKEM768(), nil
	case nameHPKE13KE:
		return hpke.MLKEM1024(), nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, alg)
	}
}

// keyEncryptionInfo builds the HPKE info parameter for key encryption as
// defined in Section 6 of draft-ietf-jose-hpke-encrypt-22, with an empty
// recipient_extra_info:
//
//	"JOSE-HPKE rcpt" || 0xff || enc || 0xff
func keyEncryptionInfo(calg string) []byte {
	const prefix = "JOSE-HPKE rcpt\xff"
	info := make([]byte, 0, len(prefix)+len(calg)+1)
	info = append(info, prefix...)
	info = append(info, calg...)
	return append(info, 0xff)
}

func init() {
	for _, alg := range []jwa.KeyEncryptionAlgorithm{algHPKE8KE, algHPKE9KE, algHPKE10KE, algHPKE12KE, algHPKE13KE} {
		name := alg.String()
		panicOnRegistrationError(jwa.RegisterKeyEncryptionAlgorithm(alg))
		// jwe.Encrypt and jwe.Decrypt take the HPKE key encryption path for
		// any identifier registered here.
		panicOnRegistrationError(jwebb.RegisterHPKEAlgorithm(name))
		// The kind of an AKP key includes its "alg" member.
		panicOnRegistrationError(jwk.RegisterKeyExporter(jwk.KeyKind(jwa.AKP().String()+":"+name), jwk.KeyExportFunc(exportKey)))
	}
	panicOnRegistrationError(jwk.RegisterKeyImporter(jwk.KeyImportFunc[*PublicKey](importPublicKey)))
	panicOnRegistrationError(jwk.RegisterKeyImporter(jwk.KeyImportFunc[*PrivateKey](importPrivateKey)))
}

func panicOnRegistrationError(err error) {
	if err != nil {
		panic(fmt.Sprintf("hpkepq: registration failed: %s", err))
	}
}
