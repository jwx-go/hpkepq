package hpkepq_test

import (
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"
)

// FuzzDecrypt feeds arbitrary messages to jwe.Decrypt with the key of each
// draft example. Any input must produce either a plaintext or an error.
func FuzzDecrypt(f *testing.F) {
	type recipient struct {
		alg jwa.KeyEncryptionAlgorithm
		key jwk.Key
	}
	examples := loadDraftExamples(f)
	recipients := make([]recipient, 0, len(examples))
	for _, ex := range examples {
		alg, ok := jwa.LookupKeyEncryptionAlgorithm(ex.Alg)
		require.True(f, ok)
		key, err := jwk.ParseKey(ex.Key)
		require.NoError(f, err)
		recipients = append(recipients, recipient{alg: alg, key: key})
		f.Add([]byte(ex.Compact))
		f.Add([]byte(ex.Flat))
	}

	f.Fuzz(func(_ *testing.T, message []byte) {
		for _, r := range recipients {
			_, _ = jwe.Decrypt(message, jwe.WithKey(r.alg, r.key))
		}
	})
}

// FuzzParseKey feeds arbitrary JSON to the JWK parser and encrypts to any
// key it accepts.
func FuzzParseKey(f *testing.F) {
	for _, ex := range loadDraftExamples(f) {
		f.Add([]byte(ex.Key))
	}

	f.Fuzz(func(_ *testing.T, data []byte) {
		key, err := jwk.ParseKey(data)
		if err != nil {
			return
		}
		alg, ok := key.Algorithm()
		if !ok {
			return
		}
		keyAlg, ok := jwa.LookupKeyEncryptionAlgorithm(alg.String())
		if !ok {
			return
		}
		_, _ = jwe.Encrypt([]byte(payload), jwe.WithKey(keyAlg, key))
	})
}
