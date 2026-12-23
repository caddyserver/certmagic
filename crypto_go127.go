//go:build go1.27

package certmagic

import (
	"crypto"
	"crypto/mldsa"
)

func maybePQCDecode(key crypto.PrivateKey) crypto.Signer {
	switch key := key.(type) {
	case *mldsa.PrivateKey:
		return key
	}

	return nil
}

func maybePQCKeyGen(kt KeyType) (crypto.PrivateKey, error) {
	switch kt {
	case MLDSA44:
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case MLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case MLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}

	return nil, nil
}

func maybePQCKeyMatches(priv crypto.PrivateKey, kt KeyType) bool {
	key, ok := priv.(*mldsa.PrivateKey)
	if !ok {
		return false
	}
	switch kt {
	case MLDSA44:
		return key.PublicKey().Parameters() == mldsa.MLDSA44()
	case MLDSA65:
		return key.PublicKey().Parameters() == mldsa.MLDSA65()
	case MLDSA87:
		return key.PublicKey().Parameters() == mldsa.MLDSA87()
	}
	return false
}
