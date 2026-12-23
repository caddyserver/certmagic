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
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"go.uber.org/zap"
)

// getAccountToUse will either load or create an account based on the configuration of the issuer.
// It will try to get one from storage if one exists, and if not, it will create one, all the while
// honoring the configured account key (if any) to restrict which account is used.
func (iss *ACMEIssuer) getAccountToUse(ctx context.Context, directory string) (acme.Account, error) {
	var account acme.Account
	var err error
	if iss.AccountKey != nil {
		if iss.AccountKeyPEM != "" {
			return acme.Account{}, fmt.Errorf("AccountKey and AccountKeyPEM are mutually exclusive")
		}
		return iss.loadSignerAccount(ctx, directory, iss.AccountKey)
	}
	if iss.AccountKeyPEM != "" {
		iss.Logger.Info("using configured ACME account")
		account, err = iss.GetAccount(ctx, []byte(iss.AccountKeyPEM))
	} else {
		account, err = iss.loadOrCreateAccount(ctx, directory, iss.getEmail())
	}
	if err != nil {
		return acme.Account{}, fmt.Errorf("getting ACME account: %v", err)
	}
	return account, nil
}

// loadOrCreateAccount either loads or creates a new account, depending on if
// an account can be found in storage for the given CA + email combo.
func (am *ACMEIssuer) loadOrCreateAccount(ctx context.Context, ca, email string) (acme.Account, error) {
	acct, err := am.loadAccount(ctx, ca, email)
	if errors.Is(err, fs.ErrNotExist) {
		am.Logger.Info("creating new account because no account for configured email is known to us",
			zap.String("email", email),
			zap.String("ca", ca),
			zap.Error(err))
		return am.newAccount(email)
	}
	am.Logger.Debug("using existing ACME account because key found in storage associated with email",
		zap.String("email", email),
		zap.String("ca", ca))
	return acct, err
}

// loadAccount loads an account from storage, but does not create a new one.
func (am *ACMEIssuer) loadAccount(ctx context.Context, ca, email string) (acme.Account, error) {
	regBytes, err := am.config.Storage.Load(ctx, am.storageKeyUserReg(ca, email))
	if err != nil {
		return acme.Account{}, err
	}
	keyBytes, err := am.config.Storage.Load(ctx, am.storageKeyUserPrivateKey(ca, email))
	if err != nil {
		return acme.Account{}, err
	}

	var acct acme.Account
	err = json.Unmarshal(regBytes, &acct)
	if err != nil {
		return acct, err
	}
	acct.PrivateKey, err = PEMDecodePrivateKey(keyBytes)
	if err != nil {
		return acct, fmt.Errorf("could not decode account's private key: %v", err)
	}

	return acct, nil
}

// newAccount generates a new private key for a new ACME account, but
// it does not register or save the account.
func (am *ACMEIssuer) newAccount(email string) (acme.Account, error) {
	privateKey, err := am.generateAccountKey()
	if err != nil {
		return acme.Account{}, fmt.Errorf("generating private key: %w", err)
	}
	return unregisteredAccount(email, privateKey), nil
}

func (am *ACMEIssuer) generateAccountKey() (crypto.Signer, error) {
	keySource := am.AccountKeySource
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

// RolloverAccountKey rotates the private key of the managed ACME account
// at the primary CA using the ACME keyChange endpoint (RFC 8555 §7.3.5),
// and persists the updated account to storage.
//
// If newKey is nil, a new key is generated using am.AccountKeySource
// (defaulting to ECDSA P-384). Supported key types depend on the CA;
// acmez supports RSA, ECDSA (P-256, P-384, P-521), and (on Go 1.27+)
// ML-DSA-44, ML-DSA-65, and ML-DSA-87 (RFC 9964).
//
// RolloverAccountKey cannot be used with externally managed AccountKey
// or static AccountKeyPEM; those keys must be rotated by their provider.
func (am *ACMEIssuer) RolloverAccountKey(ctx context.Context, newKey crypto.Signer) (acme.Account, error) {
	if am.config == nil || am.config.Storage == nil {
		return acme.Account{}, fmt.Errorf("missing config or storage (must use NewACMEIssuer)")
	}
	if am.AccountKey != nil || am.AccountKeyPEM != "" {
		return acme.Account{}, fmt.Errorf("cannot roll over externally managed AccountKey or AccountKeyPEM")
	}
	logger := am.Logger
	if logger == nil {
		logger = zap.NewNop()
	}

	if am.getEmail() == "" {
		if err := am.setEmail(ctx, false); err != nil {
			return acme.Account{}, fmt.Errorf("resolving ACME account email: %w", err)
		}
	}
	email := am.getEmail()

	client, err := am.newBasicACMEClient()
	if err != nil {
		return acme.Account{}, err
	}

	lockKey := "rollover_acme_account_" + StorageKeys.Safe(am.issuerKey(client.Directory))
	if email != "" {
		lockKey += "_" + StorageKeys.Safe(email)
	}
	if err := acquireLock(ctx, am.config.Storage, lockKey); err != nil {
		return acme.Account{}, fmt.Errorf("locking account key rollover: %w", err)
	}
	defer func() {
		if err := releaseLock(ctx, am.config.Storage, lockKey); err != nil {
			logger.Error("failed to unlock account key rollover lock", zap.Error(err))
		}
	}()

	acct, err := am.loadAccount(ctx, client.Directory, email)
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

	// Ensure the replacement key can be PEM-encoded before rolling it on the CA.
	if _, err := PEMEncodePrivateKey(newKey); err != nil {
		return acme.Account{}, fmt.Errorf("encoding replacement account key: %w", err)
	}

	updated, err := client.AccountKeyRollover(ctx, acct, newKey)
	if err != nil {
		return acme.Account{}, err
	}

	// The CA has already switched to the new key; do not let caller
	// cancellation prevent persisting it to storage.
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := am.saveAccount(saveCtx, client.Directory, updated); err != nil {
		logger.Error("ACME account key was rolled over on the CA, but saving the new key to storage failed",
			zap.String("ca", client.Directory),
			zap.String("account", updated.Location),
			zap.Error(err))
		return updated, fmt.Errorf("saving rolled-over ACME account (CA already updated): %w", err)
	}

	logger.Info("rolled over ACME account key",
		zap.String("ca", client.Directory),
		zap.String("account", updated.Location))

	return updated, nil
}

func unregisteredAccount(email string, key crypto.Signer) acme.Account {
	acct := acme.Account{PrivateKey: key}
	if email != "" {
		acct.Contact = []string{"mailto:" + email}
	}
	return acct
}

// GetAccountWithKey retrieves an existing account at the primary CA using
// key. It caches the registration metadata without storing the private key.
// It never registers an account. Set ACMEIssuer.AccountKey for automatic
// lookup and registration during certificate management.
func (am *ACMEIssuer) GetAccountWithKey(ctx context.Context, key crypto.Signer) (acme.Account, error) {
	client, err := am.newBasicACMEClient()
	if err != nil {
		return acme.Account{}, err
	}
	acct, err := am.loadSignerAccount(ctx, client.Directory, key)
	if err != nil || acct.Status != "" {
		return acct, err
	}
	return am.lookupSignerAccount(ctx, client.Client, key)
}

// Include the full directory URL because issuer keys can omit query parameters.
// Hex keeps the identifier distinct on case-insensitive storage.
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

func (am *ACMEIssuer) loadSignerAccount(ctx context.Context, directory string, key crypto.Signer) (acme.Account, error) {
	id, err := signerAccountID(directory, key)
	if err != nil {
		return acme.Account{}, err
	}
	data, err := am.config.Storage.Load(ctx, am.signerAccountPath(directory, id))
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

func (am *ACMEIssuer) lookupSignerAccount(ctx context.Context, client *acme.Client, key crypto.Signer) (acme.Account, error) {
	acct, err := client.GetAccount(ctx, acme.Account{PrivateKey: key})
	if err != nil {
		return acme.Account{}, fmt.Errorf("looking up ACME account: %w", err)
	}
	return acct, am.saveSignerAccount(ctx, client.Directory, acct)
}

func (am *ACMEIssuer) saveSignerAccount(ctx context.Context, directory string, acct acme.Account) error {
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
	return am.config.Storage.Store(ctx, am.signerAccountPath(directory, id), data)
}

// GetAccount first tries loading the account with the associated private key from storage.
// If it does not exist in storage, it will be retrieved from the ACME server and added to storage.
// The account must already exist; it does not create a new account.
func (am *ACMEIssuer) GetAccount(ctx context.Context, privateKeyPEM []byte) (acme.Account, error) {
	email := am.getEmail()
	if email == "" {
		if account, err := am.loadAccountByKey(ctx, privateKeyPEM); err == nil {
			return account, nil
		}
	} else {
		keyBytes, err := am.config.Storage.Load(ctx, am.storageKeyUserPrivateKey(am.CA, email))
		if err == nil && bytes.Equal(bytes.TrimSpace(keyBytes), bytes.TrimSpace(privateKeyPEM)) {
			return am.loadAccount(ctx, am.CA, email)
		}
	}
	return am.lookUpAccount(ctx, privateKeyPEM)
}

// loadAccountByKey loads the account with the given private key from storage, if it exists.
// If it does not exist, an error of type fs.ErrNotExist is returned. This is not very efficient
// for lots of accounts.
func (am *ACMEIssuer) loadAccountByKey(ctx context.Context, privateKeyPEM []byte) (acme.Account, error) {
	accountList, err := am.config.Storage.List(ctx, am.storageKeyUsersPrefix(am.CA), false)
	if err != nil {
		return acme.Account{}, err
	}
	for _, accountFolderKey := range accountList {
		email := path.Base(accountFolderKey)
		keyBytes, err := am.config.Storage.Load(ctx, am.storageKeyUserPrivateKey(am.CA, email))
		if err != nil {
			// Try the next account: This one is missing its private key, if it turns out to be the one we're looking
			// for we will try to save it again after confirming with the ACME server.
			continue
		}
		if bytes.Equal(bytes.TrimSpace(keyBytes), bytes.TrimSpace(privateKeyPEM)) {
			// Found the account with the correct private key, try loading it. If this fails we we will follow
			// the same procedure as if the private key was not found and confirm with the ACME server before saving
			// it again.
			return am.loadAccount(ctx, am.CA, email)
		}
	}
	return acme.Account{}, fs.ErrNotExist
}

// lookUpAccount looks up the account associated with privateKeyPEM from the ACME server.
// If the account is found by the server, it will be saved to storage and returned.
func (am *ACMEIssuer) lookUpAccount(ctx context.Context, privateKeyPEM []byte) (acme.Account, error) {
	client, err := am.newACMEClient(false)
	if err != nil {
		return acme.Account{}, fmt.Errorf("creating ACME client: %v", err)
	}

	privateKey, err := PEMDecodePrivateKey([]byte(privateKeyPEM))
	if err != nil {
		return acme.Account{}, fmt.Errorf("decoding private key: %v", err)
	}

	// look up the account
	account := acme.Account{PrivateKey: privateKey}
	account, err = client.GetAccount(ctx, account)
	if err != nil {
		return acme.Account{}, fmt.Errorf("looking up account with server: %v", err)
	}

	// save the account details to storage
	err = am.saveAccount(ctx, client.Directory, account)
	if err != nil {
		return account, fmt.Errorf("could not save account to storage: %v", err)
	}

	return account, nil
}

// saveAccount persists an ACME account's info and private key to storage.
// It does NOT register the account via ACME or prompt the user.
func (am *ACMEIssuer) saveAccount(ctx context.Context, ca string, account acme.Account) error {
	regBytes, err := json.MarshalIndent(account, "", "\t")
	if err != nil {
		return err
	}
	keyBytes, err := PEMEncodePrivateKey(account.PrivateKey)
	if err != nil {
		return err
	}
	// extract primary contact (email), without scheme (e.g. "mailto:")
	primaryContact := getPrimaryContact(account)
	all := []keyValue{
		{
			key:   am.storageKeyUserReg(ca, primaryContact),
			value: regBytes,
		},
		{
			key:   am.storageKeyUserPrivateKey(ca, primaryContact),
			value: keyBytes,
		},
	}
	return storeTx(ctx, am.config.Storage, all)
}

// deleteAccountLocally deletes the registration info and private key of the account
// for the given CA from storage.
func (am *ACMEIssuer) deleteAccountLocally(ctx context.Context, ca string, account acme.Account) error {
	if am.AccountKey != nil {
		id, err := signerAccountID(ca, account.PrivateKey)
		if err != nil {
			return err
		}
		return am.config.Storage.Delete(ctx, am.signerAccountPath(ca, id))
	}
	primaryContact := getPrimaryContact(account)
	if err := am.config.Storage.Delete(ctx, am.storageKeyUserReg(ca, primaryContact)); err != nil {
		return err
	}
	return am.config.Storage.Delete(ctx, am.storageKeyUserPrivateKey(ca, primaryContact))
}

// setEmail does everything it can to obtain an email address
// from the user within the scope of memory and storage to use
// for ACME TLS. If it cannot get an email address, it does nothing
// (If user is prompted, it will warn the user of
// the consequences of an empty email.) This function MAY prompt
// the user for input. If allowPrompts is false, the user
// will NOT be prompted and an empty email may be returned.
func (am *ACMEIssuer) setEmail(ctx context.Context, allowPrompts bool) error {
	leEmail := am.Email

	// First try package default email, or a discovered email address
	if leEmail == "" {
		leEmail = DefaultACME.Email
	}
	if leEmail == "" {
		discoveredEmailMu.Lock()
		leEmail = discoveredEmail
		discoveredEmailMu.Unlock()
	}

	// Then try to get most recent user email from storage
	var gotRecentEmail bool
	if leEmail == "" {
		leEmail, gotRecentEmail = am.mostRecentAccountEmail(ctx, am.CA)
	}
	if !gotRecentEmail && leEmail == "" && allowPrompts {
		// Looks like there is no email address readily available,
		// so we will have to ask the user if we can.
		var err error
		leEmail, err = am.promptUserForEmail()
		if err != nil {
			return err
		}

		// User might have just signified their agreement
		am.mu.Lock()
		am.agreed = DefaultACME.Agreed
		am.mu.Unlock()
	}

	// Save the email for later and ensure it is consistent
	// for repeated use; then update cfg with the email
	leEmail = strings.TrimSpace(strings.ToLower(leEmail))
	discoveredEmailMu.Lock()
	if discoveredEmail == "" {
		discoveredEmail = leEmail
	}
	discoveredEmailMu.Unlock()

	// The unexported email field is the one we use
	// because we have thread-safe control over it
	am.mu.Lock()
	am.email = leEmail
	am.mu.Unlock()

	return nil
}

// promptUserForEmail prompts the user for an email address
// and returns the email address they entered (which could
// be the empty string). If no error is returned, then Agreed
// will also be set to true, since continuing through the
// prompt signifies agreement.
func (am *ACMEIssuer) promptUserForEmail() (string, error) {
	// prompt the user for an email address and terms agreement
	reader := bufio.NewReader(stdin)
	am.promptUserAgreement("")
	fmt.Println("Please enter your email address to signify agreement and to be notified")
	fmt.Println("in case of issues. You can leave it blank, but we don't recommend it.")
	fmt.Print("  Email address: ")
	leEmail, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("reading email address: %v", err)
	}
	leEmail = strings.TrimSpace(leEmail)
	DefaultACME.Agreed = true
	return leEmail, nil
}

// promptUserAgreement simply outputs the standard user
// agreement prompt with the given agreement URL.
// It outputs a newline after the message.
func (am *ACMEIssuer) promptUserAgreement(agreementURL string) {
	userAgreementPrompt := `Your sites will be served over HTTPS automatically using an automated CA.
By continuing, you agree to the CA's terms of service`
	if agreementURL == "" {
		fmt.Printf("\n\n%s.\n", userAgreementPrompt)
		return
	}
	fmt.Printf("\n\n%s at:\n  %s\n", userAgreementPrompt, agreementURL)
}

// askUserAgreement prompts the user to agree to the agreement
// at the given agreement URL via stdin. It returns whether the
// user agreed or not.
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
	return storageKeyACMECAPrefix(am.issuerKey(caURL))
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

// storageSafeUserKey returns a key for the given email, with the default
// filename, and the filename ending in the given extension.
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

// emailUsername returns the username portion of an email address (part before
// '@') or the original input if it can't find the "@" symbol.
func (*ACMEIssuer) emailUsername(email string) string {
	at := strings.Index(email, "@")
	if at == -1 {
		return email
	} else if at == 0 {
		return email[1:]
	}
	return email[:at]
}

// mostRecentAccountEmail finds the most recently-written account file
// in storage. Since this is part of a complex sequence to get a user
// account, errors here are discarded to simplify code flow in
// the caller, and errors are not important here anyway.
func (am *ACMEIssuer) mostRecentAccountEmail(ctx context.Context, caURL string) (string, bool) {
	accountList, err := am.config.Storage.List(ctx, am.storageKeyUsersPrefix(caURL), false)
	if err != nil || len(accountList) == 0 {
		return "", false
	}

	// get all the key infos ahead of sorting, because
	// we might filter some out
	stats := make(map[string]KeyInfo)
	for i := 0; i < len(accountList); i++ {
		u := accountList[i]
		keyInfo, err := am.config.Storage.Stat(ctx, u)
		if err != nil {
			continue
		}
		if keyInfo.IsTerminal {
			// I found a bug when macOS created a .DS_Store file in
			// the users folder, and CertMagic tried to use that as
			// the user email because it was newer than the other one
			// which existed... sure, this isn't a perfect fix but
			// frankly one's OS shouldn't mess with the data folder
			// in the first place.
			accountList = append(accountList[:i], accountList[i+1:]...)
			i--
			continue
		}
		stats[u] = keyInfo
	}

	sort.Slice(accountList, func(i, j int) bool {
		iInfo := stats[accountList[i]]
		jInfo := stats[accountList[j]]
		return jInfo.Modified.Before(iInfo.Modified)
	})

	if len(accountList) == 0 {
		return "", false
	}

	// A concurrent save may have written only the registration. Creating an
	// account here would mistake the folder name (e.g. "default") for a contact.
	account, err := am.loadAccount(ctx, caURL, path.Base(accountList[0]))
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
	key += "_" + getPrimaryContact(acc)
	return key
}

// getPrimaryContact returns the first contact on the account (if any)
// without the scheme. (I guess we assume an email address.)
func getPrimaryContact(account acme.Account) string {
	// TODO: should this be abstracted with some lower-level helper?
	var primaryContact string
	if len(account.Contact) > 0 {
		primaryContact = account.Contact[0]
		if idx := strings.Index(primaryContact, ":"); idx >= 0 {
			primaryContact = primaryContact[idx+1:]
		}
	}
	return primaryContact
}

// When an email address is not explicitly specified, we can remember
// the last one we discovered to avoid having to ask again later.
// (We used to store this in DefaultACME.Email but it was racey; see #127)
var (
	discoveredEmail   string
	discoveredEmailMu sync.Mutex
)

// stdin is used to read the user's input if prompted;
// this is changed by tests during tests.
var stdin = io.ReadWriter(os.Stdin)

// The name of the folder for accounts where the email
// address was not provided; default 'username' if you will,
// but only for local/storage use, not with the CA.
const emptyEmail = "default"
