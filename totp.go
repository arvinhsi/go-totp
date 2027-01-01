// Package totp generates and validates time-based one-time passwords (RFC 6238)
// that work with common authenticator apps.
//
// The parameters are fixed to the values those apps support reliably:
// HMAC-SHA-1, 6 digits and a 30-second period.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 default; HMAC-SHA-1 does not rely on collision resistance.
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// Digits is the length of a code.
	Digits = 6
	// Period is the number of seconds each code covers.
	Period = 30
	// SecretSize is the size in bytes of secrets returned by GenerateSecret.
	SecretSize = 20
	// MinSecretSize is the smallest secret, in bytes, that this package accepts.
	MinSecretSize = 16

	skew = 1
	// modulus must equal 10^Digits.
	modulus = 1_000_000
)

var (
	// ErrInvalidCode means the code is malformed, wrong, expired or already used.
	ErrInvalidCode = errors.New("totp: invalid code")
	// ErrInvalidSecret means the secret is too short or is not in the EncodeSecret form.
	ErrInvalidSecret = errors.New("totp: invalid secret")
	// ErrInvalidStep means the time step is before the Unix epoch.
	ErrInvalidStep = errors.New("totp: invalid time step")
	// ErrInvalidLabel means the issuer or account is empty or contains a colon.
	ErrInvalidLabel = errors.New("totp: invalid issuer or account")
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret returns a new random secret of SecretSize bytes.
func GenerateSecret() []byte {
	secret := make([]byte, SecretSize)
	// crypto/rand.Read always fills the slice and never returns an error.
	_, _ = rand.Read(secret)
	return secret
}

// EncodeSecret returns the unpadded base32 form that users can type into an app.
func EncodeSecret(secret []byte) string {
	return encoding.EncodeToString(secret)
}

// DecodeSecret parses the output of EncodeSecret. It accepts only canonical unpadded
// base32, so lowercase letters, padding and spaces are errors. It cannot detect every
// typing error, because a mistyped secret can still be valid base32.
func DecodeSecret(s string) ([]byte, error) {
	secret, err := encoding.DecodeString(s)
	if err != nil || len(secret) < MinSecretSize || EncodeSecret(secret) != s {
		return nil, ErrInvalidSecret
	}
	return secret, nil
}

// Step returns the time step that contains t.
func Step(t time.Time) int64 {
	seconds := t.Unix()
	step := seconds / Period
	if seconds%Period < 0 {
		step--
	}
	return step
}

// Code returns the code for a time step.
func Code(secret []byte, step int64) (string, error) {
	if len(secret) < MinSecretSize {
		return "", ErrInvalidSecret
	}
	if step < 0 {
		return "", ErrInvalidStep
	}
	return code(secret, step), nil
}

// Validate checks a code against the current time step and the one on either side.
// It returns the matched step.
//
// Steps at or before lastUsedStep are rejected, so that a code works only once.
// Pass 0 if the user has never used a code. After a successful call, the caller
// must store the returned step atomically, and only if it is greater than the
// stored value; otherwise two concurrent requests could use the same code.
//
// Validate does not limit attempts. Callers must do so, because a 6-digit code
// can be guessed.
func Validate(secret []byte, input string, now time.Time, lastUsedStep int64) (int64, error) {
	if len(secret) < MinSecretSize {
		return 0, ErrInvalidSecret
	}
	if !wellFormed(input) {
		return 0, ErrInvalidCode
	}

	current := Step(now)
	var matched int64
	found := false
	for step := current - skew; step <= current+skew; step++ {
		if step <= lastUsedStep || step < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(code(secret, step)), []byte(input)) == 1 {
			matched, found = step, true
		}
	}
	if !found {
		return 0, ErrInvalidCode
	}
	return matched, nil
}

// URI returns the otpauth URI to show as a QR code. It contains the secret, so
// do not log it or send it to a third-party QR code service.
func URI(issuer, account string, secret []byte) (string, error) {
	if len(secret) < MinSecretSize {
		return "", ErrInvalidSecret
	}
	if !validLabel(issuer) || !validLabel(account) {
		return "", ErrInvalidLabel
	}
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		escape(issuer), escape(account), EncodeSecret(secret), escape(issuer), Digits, Period), nil
}

func code(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step)) //nolint:gosec // Callers reject negative steps.
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, value%modulus)
}

func wellFormed(s string) bool {
	if len(s) != Digits {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validLabel(s string) bool {
	return strings.TrimSpace(s) != "" && !strings.Contains(s, ":")
}

// escape uses %20 for spaces because some authenticator apps display "+" literally.
func escape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}
