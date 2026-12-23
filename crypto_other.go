//go:build !go1.27

package certmagic

import (
	"crypto"
	"fmt"
)

func maybePQCDecode(key crypto.PrivateKey) crypto.Signer {
	return nil
}

func maybePQCKeyGen(kt KeyType) (crypto.PrivateKey, error) {
	switch kt {
	case MLDSA44, MLDSA65, MLDSA87:
		return nil, fmt.Errorf("key type %s requires Go 1.27 or later", kt)
	}
	return nil, nil
}

func maybePQCKeyMatches(priv crypto.PrivateKey, kt KeyType) bool {
	return false
}
