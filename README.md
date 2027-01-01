# go-totp

[![CI](https://github.com/arvinhsi/go-totp/actions/workflows/ci.yml/badge.svg)](https://github.com/arvinhsi/go-totp/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/arvinhsi/go-totp.svg)](https://pkg.go.dev/github.com/arvinhsi/go-totp)

A small Go package for two-factor authentication with authenticator apps (TOTP, [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)). It uses only the standard library.

- **Few options.** Codes are always HMAC-SHA-1, 6 digits and 30 seconds, which authenticator apps support reliably.
- **Reuse protection in the API.** `Validate` takes the last used time step and returns the new one.
- **Strict input.** Codes must be exactly 6 ASCII digits. Secrets must be at least 16 bytes.

## Install

```sh
go get github.com/arvinhsi/go-totp
```

Requires Go 1.26 or later.

The API may change before v1.0.0. Read the [release notes](https://github.com/arvinhsi/go-totp/releases) before you upgrade.

## Use

Set up a user:

```go
secret := totp.GenerateSecret()
uri, err := totp.URI("Example", "user@example.com", secret)
// Show uri as a QR code. Also show totp.EncodeSecret(secret) for manual entry.
// Enable two-factor authentication only after Validate accepts a code from the user,
// and store the step it returns so that the same code cannot be used to sign in.
```

Check a code at sign-in:

```go
step, err := totp.Validate(secret, input, time.Now(), lastUsedStep)
if err != nil {
	// Count the failed attempt and reject the sign-in.
}
// Store step before you sign the user in.
```

Store the step with a conditional update, and reject the sign-in if no row changed. This stops two concurrent requests from using the same code. The column must be `NOT NULL DEFAULT 0`:

```sql
UPDATE user_totp SET last_used_step = ? WHERE user_id = ? AND last_used_step < ?
```

## What your application must do

This package only generates and checks codes. Your application must also:

- limit failed attempts for each account
- encrypt secrets at rest, and keep secrets, codes and URIs out of logs
- create QR codes locally, not with a third-party service
- provide recovery codes or another way to regain access
- keep the server clock synchronized

TOTP does not stop phishing sites that relay codes in real time. Use passkeys if you need that protection.

## Out of scope

HOTP, SHA-256 or SHA-512, other code lengths or periods, parsing `otpauth` URIs, and QR code images.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE)
