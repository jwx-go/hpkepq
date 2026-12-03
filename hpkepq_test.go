package hpkepq_test

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"

	"github.com/jwx-go/hpkepq/v4"
)

const payload = "hpkepq test payload"

type algorithmCase struct {
	alg      jwa.KeyEncryptionAlgorithm
	pubSize  int
	privSize int
}

func algorithmCases() []algorithmCase {
	return []algorithmCase{
		{alg: hpkepq.HPKE8KE(), pubSize: 1249, privSize: 32},
		{alg: hpkepq.HPKE9KE(), pubSize: 1216, privSize: 32},
		{alg: hpkepq.HPKE10KE(), pubSize: 1665, privSize: 32},
		{alg: hpkepq.HPKE12KE(), pubSize: 1184, privSize: 64},
		{alg: hpkepq.HPKE13KE(), pubSize: 1568, privSize: 64},
	}
}

// draftExample is one entry of the examples in Appendix A of
// draft-ietf-jose-hpke-pq-pqt-02.
type draftExample struct {
	Alg     string          `json:"alg"`
	Key     json.RawMessage `json:"key"`
	Flat    json.RawMessage `json:"flat"`
	Compact string          `json:"compact"`
}

func loadDraftExamples(tb testing.TB) []draftExample {
	tb.Helper()
	raw, err := os.ReadFile("testdata/draft-ietf-jose-hpke-pq-pqt-02.json")
	require.NoError(tb, err)
	var examples []draftExample
	require.NoError(tb, json.Unmarshal(raw, &examples))
	require.Len(tb, examples, len(algorithmCases()))
	return examples
}

func TestDraftExamples(t *testing.T) {
	const plaintext = "You can trust us to stick with you through thick and thin\u2013to the bitter end. " +
		"And you can trust us to keep any secret of yours\u2013closer than you keep it yourself. " +
		"But you cannot trust us to let you face trouble alone, and go off without a word. " +
		"We are your friends, Frodo."
	for _, ex := range loadDraftExamples(t) {
		t.Run(ex.Alg, func(t *testing.T) {
			alg, ok := jwa.LookupKeyEncryptionAlgorithm(ex.Alg)
			require.True(t, ok, "algorithm should be registered")

			key, err := jwk.ParseKey(ex.Key)
			require.NoError(t, err)

			for name, message := range map[string][]byte{"flattened": ex.Flat, "compact": []byte(ex.Compact)} {
				got, err := jwe.Decrypt(message, jwe.WithKey(alg, key))
				require.NoError(t, err, name)
				require.Equal(t, plaintext, string(got), name)
			}

			var members struct {
				Kid  string `json:"kid"`
				Pub  string `json:"pub"`
				Priv string `json:"priv"`
			}
			require.NoError(t, json.Unmarshal(ex.Key, &members))
			priv, err := base64.RawURLEncoding.DecodeString(members.Priv)
			require.NoError(t, err)

			sk, err := hpkepq.NewPrivateKey(alg, priv)
			require.NoError(t, err)
			require.Equal(t, members.Pub, base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes()))
			serialized, err := sk.Bytes()
			require.NoError(t, err)
			require.Equal(t, priv, serialized)

			thumbprint, err := key.Thumbprint(crypto.SHA256)
			require.NoError(t, err)
			require.Equal(t, members.Kid, base64.RawURLEncoding.EncodeToString(thumbprint))
		})
	}
}

func TestEncryptDecrypt(t *testing.T) {
	for _, tc := range algorithmCases() {
		t.Run(tc.alg.String(), func(t *testing.T) {
			sk, err := hpkepq.GenerateKey(tc.alg)
			require.NoError(t, err)
			require.Equal(t, tc.alg, sk.Algorithm())
			require.Equal(t, tc.alg, sk.PublicKey().Algorithm())
			require.Len(t, sk.PublicKey().Bytes(), tc.pubSize)
			priv, err := sk.Bytes()
			require.NoError(t, err)
			require.Len(t, priv, tc.privSize)

			for _, calg := range []jwa.ContentEncryptionAlgorithm{jwa.A128GCM(), jwa.A256GCM(), jwa.A256CBC_HS512()} {
				encrypted, err := jwe.Encrypt([]byte(payload),
					jwe.WithKey(tc.alg, sk.PublicKey()), jwe.WithContentEncryption(calg))
				require.NoError(t, err)

				msg, err := jwe.Parse(encrypted)
				require.NoError(t, err)
				headerAlg, ok := msg.ProtectedHeaders().Algorithm()
				require.True(t, ok)
				require.Equal(t, tc.alg, headerAlg)
				ek, ok := msg.ProtectedHeaders().EncapsulatedKey()
				require.True(t, ok)
				require.NotEmpty(t, ek)

				decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(tc.alg, sk))
				require.NoError(t, err)
				require.Equal(t, payload, string(decrypted))
			}
		})
	}
}

func TestDecryptWithOtherKeyFails(t *testing.T) {
	for _, tc := range algorithmCases() {
		t.Run(tc.alg.String(), func(t *testing.T) {
			sk, err := hpkepq.GenerateKey(tc.alg)
			require.NoError(t, err)
			other, err := hpkepq.GenerateKey(tc.alg)
			require.NoError(t, err)

			encrypted, err := jwe.Encrypt([]byte(payload), jwe.WithKey(tc.alg, sk.PublicKey()))
			require.NoError(t, err)
			_, err = jwe.Decrypt(encrypted, jwe.WithKey(tc.alg, other))
			require.Error(t, err)
		})
	}
}

func TestKeyRejectsOtherAlgorithm(t *testing.T) {
	sk, err := hpkepq.GenerateKey(hpkepq.HPKE9KE())
	require.NoError(t, err)

	_, _, err = sk.PublicKey().EncryptHPKE(make([]byte, 32), hpkepq.HPKE12KE().String(), jwa.A256GCM().String())
	require.ErrorIs(t, err, hpkepq.ErrAlgorithmMismatch)

	_, err = sk.DecryptHPKE(nil, hpkepq.HPKE12KE().String(), jwa.A256GCM().String(), nil)
	require.ErrorIs(t, err, hpkepq.ErrAlgorithmMismatch)

	_, err = jwe.Encrypt([]byte(payload), jwe.WithKey(hpkepq.HPKE12KE(), sk.PublicKey()))
	require.Error(t, err)
}

func TestUnsupportedAlgorithm(t *testing.T) {
	_, err := hpkepq.GenerateKey(jwa.RSA_OAEP())
	require.ErrorIs(t, err, hpkepq.ErrUnsupportedAlgorithm)
	_, err = hpkepq.NewPublicKey(jwa.RSA_OAEP(), make([]byte, 32))
	require.ErrorIs(t, err, hpkepq.ErrUnsupportedAlgorithm)
	_, err = hpkepq.NewPrivateKey(jwa.RSA_OAEP(), make([]byte, 32))
	require.ErrorIs(t, err, hpkepq.ErrUnsupportedAlgorithm)
}

func TestWrongKeySizes(t *testing.T) {
	for _, tc := range algorithmCases() {
		t.Run(tc.alg.String(), func(t *testing.T) {
			for _, size := range []int{0, tc.pubSize - 1, tc.pubSize + 1} {
				_, err := hpkepq.NewPublicKey(tc.alg, make([]byte, size))
				require.Error(t, err, "public key of %d bytes", size)
			}
			for _, size := range []int{0, tc.privSize - 1, tc.privSize + 1} {
				_, err := hpkepq.NewPrivateKey(tc.alg, make([]byte, size))
				require.Error(t, err, "private key of %d bytes", size)
			}
		})
	}
}

func TestPrivateKeyIsRedacted(t *testing.T) {
	sk, err := hpkepq.GenerateKey(hpkepq.HPKE12KE())
	require.NoError(t, err)
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		require.Equal(t, "hpkepq.PrivateKey{redacted}", fmt.Sprintf(format, sk), format)
	}
}

func TestMultipleRecipients(t *testing.T) {
	first, err := hpkepq.GenerateKey(hpkepq.HPKE9KE())
	require.NoError(t, err)
	second, err := hpkepq.GenerateKey(hpkepq.HPKE12KE())
	require.NoError(t, err)

	encrypted, err := jwe.Encrypt([]byte(payload), jwe.WithJSON(),
		jwe.WithKey(first.Algorithm(), first.PublicKey()),
		jwe.WithKey(second.Algorithm(), second.PublicKey()))
	require.NoError(t, err)

	for _, sk := range []*hpkepq.PrivateKey{first, second} {
		decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(sk.Algorithm(), sk))
		require.NoError(t, err, sk.Algorithm())
		require.Equal(t, payload, string(decrypted), sk.Algorithm())
	}
}
