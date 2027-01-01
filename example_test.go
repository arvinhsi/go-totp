package totp_test

import (
	"fmt"
	"time"

	"github.com/arvinhsi/go-totp"
)

func ExampleValidate() {
	secret := []byte("12345678901234567890")
	now := time.Unix(1234567890, 0)

	step, err := totp.Validate(secret, "005924", now, 0)
	fmt.Println(step, err)

	_, err = totp.Validate(secret, "005924", now, step)
	fmt.Println(err)
	// Output:
	// 41152263 <nil>
	// totp: invalid code
}
