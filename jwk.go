package hpkepq

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwk/jwkunsafe"
)

func importPublicKey(src *PublicKey) (jwk.Key, error) {
	if _, err := kemFor(src.alg.String()); err != nil {
		return nil, err
	}
	key, err := jwkunsafe.NewPublicKey(jwa.AKP())
	if err != nil {
		return nil, fmt.Errorf("hpkepq: create AKP public key: %w", err)
	}
	if err := setMembers(key, src.alg, src.Bytes()); err != nil {
		return nil, err
	}
	return key, nil
}

func importPrivateKey(src *PrivateKey) (jwk.Key, error) {
	if _, err := kemFor(src.alg.String()); err != nil {
		return nil, err
	}
	priv, err := src.Bytes()
	if err != nil {
		return nil, err
	}
	key, err := jwkunsafe.NewKey(jwa.AKP())
	if err != nil {
		return nil, fmt.Errorf("hpkepq: create AKP private key: %w", err)
	}
	if err := key.Set(jwk.AKPPrivKey, priv); err != nil {
		return nil, fmt.Errorf(`hpkepq: set "priv": %w`, err)
	}
	if err := setMembers(key, src.alg, src.PublicKey().Bytes()); err != nil {
		return nil, err
	}
	return key, nil
}

func setMembers(key jwk.Key, alg jwa.KeyEncryptionAlgorithm, pub []byte) error {
	if err := key.Set(jwk.AKPPubKey, pub); err != nil {
		return fmt.Errorf(`hpkepq: set "pub": %w`, err)
	}
	if err := key.Set(jwk.AlgorithmKey, alg); err != nil {
		return fmt.Errorf(`hpkepq: set "alg": %w`, err)
	}
	return nil
}

// exportKey converts an AKP JWK into a *PublicKey or a *PrivateKey.
func exportKey(key jwk.Key, _ any) (any, error) {
	alg, ok := key.Algorithm()
	if !ok {
		return nil, errors.New(`hpkepq: missing "alg"`)
	}
	keyAlg := jwa.NewKeyEncryptionAlgorithm(alg.String())

	switch k := key.(type) {
	case jwk.AKPPrivateKey:
		pub, ok := k.Pub()
		if !ok {
			return nil, errors.New(`hpkepq: missing "pub"`)
		}
		priv, ok := k.Priv()
		if !ok {
			return nil, errors.New(`hpkepq: missing "priv"`)
		}
		sk, err := NewPrivateKey(keyAlg, priv)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(sk.PublicKey().Bytes(), pub) {
			return nil, errors.New(`hpkepq: "pub" does not match the key derived from "priv"`)
		}
		return sk, nil
	case jwk.AKPPublicKey:
		pub, ok := k.Pub()
		if !ok {
			return nil, errors.New(`hpkepq: missing "pub"`)
		}
		return NewPublicKey(keyAlg, pub)
	default:
		return nil, jwk.ContinueError()
	}
}
