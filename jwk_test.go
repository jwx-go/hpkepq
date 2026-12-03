package hpkepq_test

import (
	"encoding/json"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"

	"github.com/jwx-go/hpkepq/v4"
)

func TestJWKRoundTrip(t *testing.T) {
	for _, tc := range algorithmCases() {
		t.Run(tc.alg.String(), func(t *testing.T) {
			sk, err := hpkepq.GenerateKey(tc.alg)
			require.NoError(t, err)

			private, err := jwk.Import[jwk.Key](sk)
			require.NoError(t, err)
			require.Equal(t, jwa.AKP(), private.KeyType())
			alg, ok := private.Algorithm()
			require.True(t, ok)
			require.Equal(t, tc.alg.String(), alg.String())

			public, err := jwk.Import[jwk.Key](sk.PublicKey())
			require.NoError(t, err)
			derived, err := private.PublicKey()
			require.NoError(t, err)

			serialized, err := json.Marshal(private)
			require.NoError(t, err)
			parsed, err := jwk.ParseKey(serialized)
			require.NoError(t, err)

			for _, recipient := range []jwk.Key{public, derived} {
				_, hasPriv := recipient.Field(jwk.AKPPrivKey)
				require.False(t, hasPriv, "public key should not carry priv")

				encrypted, err := jwe.Encrypt([]byte(payload), jwe.WithKey(tc.alg, recipient))
				require.NoError(t, err)
				decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(tc.alg, parsed))
				require.NoError(t, err)
				require.Equal(t, payload, string(decrypted))
			}

			exportedPrivate, err := jwk.Export[*hpkepq.PrivateKey](parsed)
			require.NoError(t, err)
			require.Equal(t, sk.PublicKey().Bytes(), exportedPrivate.PublicKey().Bytes())
			exportedPublic, err := jwk.Export[*hpkepq.PublicKey](public)
			require.NoError(t, err)
			require.Equal(t, sk.PublicKey().Bytes(), exportedPublic.Bytes())
		})
	}
}

func TestJWKExportRejectsMismatchedPublicKey(t *testing.T) {
	sk, err := hpkepq.GenerateKey(hpkepq.HPKE9KE())
	require.NoError(t, err)
	other, err := hpkepq.GenerateKey(hpkepq.HPKE9KE())
	require.NoError(t, err)

	key, err := jwk.Import[jwk.Key](sk)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.AKPPubKey, other.PublicKey().Bytes()))

	_, err = jwk.Export[*hpkepq.PrivateKey](key)
	require.ErrorContains(t, err, `"pub" does not match`)
}

func TestJWKImportRejectsZeroValueKeys(t *testing.T) {
	_, err := jwk.Import[jwk.Key](&hpkepq.PublicKey{})
	require.ErrorIs(t, err, hpkepq.ErrUnsupportedAlgorithm)
	_, err = jwk.Import[jwk.Key](&hpkepq.PrivateKey{})
	require.ErrorIs(t, err, hpkepq.ErrUnsupportedAlgorithm)
}
