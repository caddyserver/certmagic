// Copyright 2015 Matthew Holt
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package certmagic

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

func (am *ACMEIssuer) getAccountToUse(ctx context.Context, env IssuerEnv, directory string) (acme.Account, error) {
	if am.Account.Key != nil {
		if am.Account.KeyPEM != "" {
			return acme.Account{}, fmt.Errorf("Account.Key and Account.KeyPEM are mutually exclusive")
		}
		return am.loadSignerAccount(ctx, env, directory, am.Account.Key)
	}
	var account acme.Account
	var err error
	if am.Account.KeyPEM != "" {
		am.loggerFor(env).Info("using configured ACME account")
		account, err = am.GetAccount(ctx, env, []byte(am.Account.KeyPEM))
	} else {
		account, err = am.loadOrCreateAccount(ctx, env, directory, am.getEmail())
	}
	if err != nil {
		return acme.Account{}, fmt.Errorf("getting ACME account: %w", err)
	}
	return account, nil
}

func (am *ACMEIssuer) loadOrCreateAccount(ctx context.Context, env IssuerEnv, ca, email string) (acme.Account, error) {
	if env.Storage == nil {
		return am.newAccount(email)
	}
	acct, err := am.loadAccount(ctx, env, ca, email)
	if errors.Is(err, fs.ErrNotExist) {
		am.loggerFor(env).Info("creating new account because no account for configured email is known",
			slog.String("email", email),
			slog.String("ca", ca))
		return am.newAccount(email)
	}
	am.loggerFor(env).Debug("using existing ACME account",
		slog.String("email", email),
		slog.String("ca", ca))
	return acct, err
}

func (am *ACMEIssuer) loadAccount(ctx context.Context, env IssuerEnv, ca, email string) (acme.Account, error) {
	if env.Storage == nil {
		return acme.Account{}, fs.ErrNotExist
	}
	regBytes, err := env.Storage.Load(ctx, am.storageKeyUserReg(ca, email))
	if err != nil {
		return acme.Account{}, err
	}
	keyBytes, err := env.Storage.Load(ctx, am.storageKeyUserPrivateKey(ca, email))
	if err != nil {
		return acme.Account{}, err
	}

	var acct acme.Account
	if err := json.Unmarshal(regBytes, &acct); err != nil {
		return acct, err
	}
	acct.PrivateKey, err = PEMDecodePrivateKey(keyBytes)
	if err != nil {
		return acct, fmt.Errorf("decoding account private key: %w", err)
	}
	return acct, nil
}

func (am *ACMEIssuer) newAccount(email string) (acme.Account, error) {
	privateKey, err := am.generateAccountKey()
	if err != nil {
		return acme.Account{}, fmt.Errorf("generating private key: %w", err)
	}
	return unregisteredAccount(email, privateKey), nil
}

func (am *ACMEIssuer) generateAccountKey() (crypto.Signer, error) {
	keySource := am.Account.KeySource
	if keySource == nil {
		keySource = StandardKeyGenerator{KeyType: P384}
	}
	key, err := keySource.GenerateKey()
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("generated account key %T does not implement crypto.Signer", key)
	}
	return signer, nil
}

// RolloverAccountKey rotates the private key of the managed ACME account at
// the primary CA using RFC 8555 §7.3.5 (keyChange) and persists the updated
// account to env.Storage.
//
// If newKey is nil, a new key is generated from am.Account.KeySource
// (defaulting to ECDSA P-384). Supports RSA, ECDSA (P-256/P-384/P-521), and
// ML-DSA-44/65/87 (RFC 9964).
func (am *ACMEIssuer) RolloverAccountKey(ctx context.Context, env IssuerEnv, newKey crypto.Signer) (acme.Account, error) {
	if env.Storage == nil {
		return acme.Account{}, fmt.Errorf("storage is required in IssuerEnv for account key rollover")
	}
	if am.Account.Key != nil || am.Account.KeyPEM != "" {
		return acme.Account{}, fmt.Errorf("cannot roll over externally managed Account.Key or Account.KeyPEM")
	}
	logger := am.loggerFor(env)

	if am.getEmail() == "" {
		if err := am.setEmail(ctx, env, false); err != nil {
			return acme.Account{}, fmt.Errorf("resolving ACME account email: %w", err)
		}
	}
	email := am.getEmail()

	client, err := am.newBasicACMEClient(env)
	if err != nil {
		return acme.Account{}, err
	}

	lockKey := "rollover_acme_account_" + StorageKeys.Safe(am.issuerKeyForURL(client.Directory))
	if email != "" {
		lockKey += "_" + StorageKeys.Safe(email)
	}
	if err := env.AcquireLock(ctx, env.Storage, lockKey); err != nil {
		return acme.Account{}, fmt.Errorf("locking account key rollover: %w", err)
	}
	defer func() {
		if err := env.ReleaseLock(ctx, env.Storage, lockKey); err != nil {
			logger.Error("failed to unlock account key rollover lock", slog.Any("error", err))
		}
	}()

	acct, err := am.loadAccount(ctx, env, client.Directory, email)
	if err != nil {
		return acme.Account{}, fmt.Errorf("loading ACME account: %w", err)
	}
	if acct.Status == "" || acct.Location == "" {
		return acme.Account{}, fmt.Errorf("ACME account is not registered")
	}

	if newKey == nil {
		newKey, err = am.generateAccountKey()
		if err != nil {
			return acme.Account{}, fmt.Errorf("generating replacement account key: %w", err)
		}
	}

	if pub, ok := newKey.Public().(interface{ Equal(crypto.PublicKey) bool }); ok && acct.PrivateKey != nil && pub.Equal(acct.PrivateKey.Public()) {
		return acme.Account{}, fmt.Errorf("replacement account key is identical to the current key")
	}

	if _, err := PEMEncodePrivateKey(newKey); err != nil {
		return acme.Account{}, fmt.Errorf("encoding replacement account key: %w", err)
	}

	updated, err := client.AccountKeyRollover(ctx, acct, newKey)
	if err != nil {
		return acme.Account{}, err
	}

	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := am.saveAccount(saveCtx, env, client.Directory, updated); err != nil {
		logger.Error("ACME account key rolled over on CA, but saving new key to storage failed",
			slog.String("ca", client.Directory),
			slog.String("account", updated.Location),
			slog.Any("error", err))
		return updated, fmt.Errorf("saving rolled-over ACME account (CA already updated): %w", err)
	}

	logger.Info("rolled over ACME account key",
		slog.String("ca", client.Directory),
		slog.String("account", updated.Location))
	return updated, nil
}

func unregisteredAccount(email string, key crypto.Signer) acme.Account {
	acct := acme.Account{PrivateKey: key}
	if email != "" {
		acct.Contact = []string{"mailto:" + email}
	}
	return acct
}

// GetAccountWithKey retrieves an existing account at the primary CA using an
// externally-managed crypto.Signer without storing its private key.
func (am *ACMEIssuer) GetAccountWithKey(ctx context.Context, env IssuerEnv, key crypto.Signer) (acme.Account, error) {
	client, err := am.newBasicACMEClient(env)
	if err != nil {
		return acme.Account{}, err
	}
	acct, err := am.loadSignerAccount(ctx, env, client.Directory, key)
	if err != nil || acct.Status != "" {
		return acct, err
	}
	return am.lookupSignerAccount(ctx, env, client.Client, key)
}

func signerAccountID(directory string, key crypto.Signer) (string, error) {
	if key == nil {
		return "", fmt.Errorf("missing ACME account signer")
	}
	acct := acme.Account{PrivateKey: key}
	thumbprint, err := acct.Thumbprint()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(directory+"\x00"+thumbprint))), nil
}

func (am *ACMEIssuer) signerAccountPath(directory, id string) string {
	return path.Join(am.storageKeyCAPrefix(directory), "accounts", id+".json")
}

func (am *ACMEIssuer) loadSignerAccount(ctx context.Context, env IssuerEnv, directory string, key crypto.Signer) (acme.Account, error) {
	if env.Storage == nil {
		return unregisteredAccount(am.getEmail(), key), nil
	}
	id, err := signerAccountID(directory, key)
	if err != nil {
		return acme.Account{}, err
	}
	data, err := env.Storage.Load(ctx, am.signerAccountPath(directory, id))
	if errors.Is(err, fs.ErrNotExist) {
		return unregisteredAccount(am.getEmail(), key), nil
	}
	if err != nil {
		return acme.Account{}, fmt.Errorf("loading ACME account: %w", err)
	}
	var acct acme.Account
	if err := json.Unmarshal(data, &acct); err != nil {
		return acme.Account{}, fmt.Errorf("decoding ACME account: %w", err)
	}
	if acct.Status == "" || acct.Location == "" {
		return acme.Account{}, fmt.Errorf("incomplete ACME account metadata")
	}
	acct.PrivateKey = key
	return acct, nil
}

func (am *ACMEIssuer) lookupSignerAccount(ctx context.Context, env IssuerEnv, client *acme.Client, key crypto.Signer) (acme.Account, error) {
	acct, err := client.GetAccount(ctx, acme.Account{PrivateKey: key})
	if err != nil {
		return acme.Account{}, fmt.Errorf("looking up ACME account: %w", err)
	}
	if env.Storage != nil {
		if err := am.saveSignerAccount(ctx, env, client.Directory, acct); err != nil {
			return acct, err
		}
	}
	return acct, nil
}

func (am *ACMEIssuer) saveSignerAccount(ctx context.Context, env IssuerEnv, directory string, acct acme.Account) error {
	if acct.Location == "" || acct.Status == "" {
		return fmt.Errorf("incomplete ACME account metadata")
	}
	id, err := signerAccountID(directory, acct.PrivateKey)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(acct, "", "\t")
	if err != nil {
		return err
	}
	return env.Storage.Store(ctx, am.signerAccountPath(directory, id), data)
}

// GetAccount loads an existing ACME account by its PEM private key from
// env.Storage, or retrieves it from the ACME server and caches it.
func (am *ACMEIssuer) GetAccount(ctx context.Context, env IssuerEnv, privateKeyPEM []byte) (acme.Account, error) {
	ca := am.effectiveCA()
	email := am.getEmail()
	if env.Storage != nil {
		if email == "" {
			if account, err := am.loadAccountByKey(ctx, env, ca, privateKeyPEM); err == nil {
				return account, nil
			}
		} else {
			keyBytes, err := env.Storage.Load(ctx, am.storageKeyUserPrivateKey(ca, email))
			if err == nil && bytes.Equal(bytes.TrimSpace(keyBytes), bytes.TrimSpace(privateKeyPEM)) {
				return am.loadAccount(ctx, env, ca, email)
			}
		}
	}
	return am.lookUpAccount(ctx, env, privateKeyPEM)
}

func (am *ACMEIssuer) loadAccountByKey(ctx context.Context, env IssuerEnv, ca string, privateKeyPEM []byte) (acme.Account, error) {
	accountList, err := env.Storage.List(ctx, am.storageKeyUsersPrefix(ca), false)
	if err != nil {
		return acme.Account{}, err
	}
	for _, accountFolderKey := range accountList {
		email := path.Base(accountFolderKey)
		keyBytes, err := env.Storage.Load(ctx, am.storageKeyUserPrivateKey(ca, email))
		if err != nil {
			continue
		}
		if bytes.Equal(bytes.TrimSpace(keyBytes), bytes.TrimSpace(privateKeyPEM)) {
			return am.loadAccount(ctx, env, ca, email)
		}
	}
	return acme.Account{}, fs.ErrNotExist
}

func (am *ACMEIssuer) lookUpAccount(ctx context.Context, env IssuerEnv, privateKeyPEM []byte) (acme.Account, error) {
	client, err := am.newBasicACMEClient(env)
	if err != nil {
		return acme.Account{}, fmt.Errorf("creating ACME client: %w", err)
	}
	privateKey, err := PEMDecodePrivateKey(privateKeyPEM)
	if err != nil {
		return acme.Account{}, fmt.Errorf("decoding private key: %w", err)
	}
	account, err := client.GetAccount(ctx, acme.Account{PrivateKey: privateKey})
	if err != nil {
		return acme.Account{}, fmt.Errorf("looking up account with server: %w", err)
	}
	if env.Storage != nil {
		if err := am.saveAccount(ctx, env, client.Directory, account); err != nil {
			return account, fmt.Errorf("saving account to storage: %w", err)
		}
	}
	return account, nil
}

func (am *ACMEIssuer) saveAccount(ctx context.Context, env IssuerEnv, ca string, account acme.Account) error {
	regBytes, err := json.MarshalIndent(account, "", "\t")
	if err != nil {
		return err
	}
	keyBytes, err := PEMEncodePrivateKey(account.PrivateKey)
	if err != nil {
		return err
	}
	primaryContact := getPrimaryContact(account)
	all := []keyValue{
		{key: am.storageKeyUserReg(ca, primaryContact), value: regBytes},
		{key: am.storageKeyUserPrivateKey(ca, primaryContact), value: keyBytes},
	}
	return storeTx(ctx, env.Storage, all)
}

func (am *ACMEIssuer) deleteAccountLocally(ctx context.Context, env IssuerEnv, ca string, account acme.Account) error {
	if env.Storage == nil {
		return nil
	}
	if am.Account.Key != nil {
		id, err := signerAccountID(ca, account.PrivateKey)
		if err != nil {
			return err
		}
		return env.Storage.Delete(ctx, am.signerAccountPath(ca, id))
	}
	primaryContact := getPrimaryContact(account)
	if err := env.Storage.Delete(ctx, am.storageKeyUserReg(ca, primaryContact)); err != nil {
		return err
	}
	return env.Storage.Delete(ctx, am.storageKeyUserPrivateKey(ca, primaryContact))
}

func (am *ACMEIssuer) setEmail(ctx context.Context, env IssuerEnv, allowPrompts bool) error {
	leEmail := am.Account.Email
	if leEmail == "" {
		leEmail = env.discovered.get()
	}
	var gotRecentEmail bool
	if leEmail == "" && env.Storage != nil {
		leEmail, gotRecentEmail = am.mostRecentAccountEmail(ctx, env, am.effectiveCA())
	}
	if !gotRecentEmail && leEmail == "" && allowPrompts {
		var err error
		leEmail, err = am.promptUserForEmail()
		if err != nil {
			return err
		}
		am.mu.Lock()
		am.agreed = true
		am.mu.Unlock()
	}

	leEmail = strings.TrimSpace(strings.ToLower(leEmail))
	env.discovered.setIfEmpty(leEmail)

	am.mu.Lock()
	am.email = leEmail
	am.mu.Unlock()
	return nil
}

func (am *ACMEIssuer) promptUserForEmail() (string, error) {
	reader := bufio.NewReader(stdin)
	am.promptUserAgreement("")
	fmt.Println("Please enter your email address to signify agreement and to be notified")
	fmt.Println("in case of issues. You can leave it blank, but we don't recommend it.")
	fmt.Print("  Email address: ")
	leEmail, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("reading email address: %w", err)
	}
	return strings.TrimSpace(leEmail), nil
}

func (am *ACMEIssuer) promptUserAgreement(agreementURL string) {
	userAgreementPrompt := `Your sites will be served over HTTPS automatically using an automated CA.
By continuing, you agree to the CA's terms of service`
	if agreementURL == "" {
		fmt.Printf("\n\n%s.\n", userAgreementPrompt)
		return
	}
	fmt.Printf("\n\n%s at:\n  %s\n", userAgreementPrompt, agreementURL)
}

func (am *ACMEIssuer) askUserAgreement(agreementURL string) bool {
	am.promptUserAgreement(agreementURL)
	fmt.Print("Do you agree to the terms? (y/n): ")
	reader := bufio.NewReader(stdin)
	answer, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes"
}

func storageKeyACMECAPrefix(issuerKey string) string {
	return path.Join(prefixACME, StorageKeys.Safe(issuerKey))
}

func (am *ACMEIssuer) storageKeyCAPrefix(caURL string) string {
	return storageKeyACMECAPrefix(am.issuerKeyForURL(caURL))
}

func (am *ACMEIssuer) storageKeyUsersPrefix(caURL string) string {
	return path.Join(am.storageKeyCAPrefix(caURL), "users")
}

func (am *ACMEIssuer) storageKeyUserPrefix(caURL, email string) string {
	if email == "" {
		email = emptyEmail
	}
	return path.Join(am.storageKeyUsersPrefix(caURL), StorageKeys.Safe(email))
}

func (am *ACMEIssuer) storageKeyUserReg(caURL, email string) string {
	return am.storageSafeUserKey(caURL, email, "registration", ".json")
}

func (am *ACMEIssuer) storageKeyUserPrivateKey(caURL, email string) string {
	return am.storageSafeUserKey(caURL, email, "private", ".key")
}

func (am *ACMEIssuer) storageSafeUserKey(ca, email, defaultFilename, extension string) string {
	if email == "" {
		email = emptyEmail
	}
	email = strings.ToLower(email)
	filename := am.emailUsername(email)
	if filename == "" {
		filename = defaultFilename
	}
	filename = StorageKeys.Safe(filename)
	return path.Join(am.storageKeyUserPrefix(ca, email), filename+extension)
}

func (*ACMEIssuer) emailUsername(email string) string {
	at := strings.Index(email, "@")
	if at == -1 {
		return email
	} else if at == 0 {
		return email[1:]
	}
	return email[:at]
}

func (am *ACMEIssuer) mostRecentAccountEmail(ctx context.Context, env IssuerEnv, caURL string) (string, bool) {
	accountList, err := env.Storage.List(ctx, am.storageKeyUsersPrefix(caURL), false)
	if err != nil || len(accountList) == 0 {
		return "", false
	}

	stats := make(map[string]KeyInfo)
	for i := 0; i < len(accountList); i++ {
		u := accountList[i]
		keyInfo, err := env.Storage.Stat(ctx, u)
		if err != nil {
			continue
		}
		if keyInfo.IsTerminal {
			accountList = append(accountList[:i], accountList[i+1:]...)
			i--
			continue
		}
		stats[u] = keyInfo
	}

	sort.Slice(accountList, func(i, j int) bool {
		return stats[accountList[j]].Modified.Before(stats[accountList[i]].Modified)
	})

	if len(accountList) == 0 {
		return "", false
	}

	account, err := am.loadAccount(ctx, env, caURL, path.Base(accountList[0]))
	if err != nil {
		return "", false
	}
	return getPrimaryContact(account), true
}

func accountRegLockKey(acc acme.Account) string {
	key := "register_acme_account"
	if len(acc.Contact) == 0 {
		return key
	}
	return key + "_" + getPrimaryContact(acc)
}

func getPrimaryContact(account acme.Account) string {
	if len(account.Contact) == 0 {
		return ""
	}
	primary := account.Contact[0]
	if idx := strings.Index(primary, ":"); idx >= 0 {
		primary = primary[idx+1:]
	}
	return primary
}

var stdin = io.ReadWriter(os.Stdin)

const emptyEmail = "default"
