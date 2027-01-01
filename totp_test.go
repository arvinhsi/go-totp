package totp

import (
	"bytes"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

var rfcSecret = []byte("12345678901234567890")

func mustCode(t *testing.T, step int64) string {
	t.Helper()
	got, err := Code(rfcSecret, step)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// RFC 6238 Appendix B (SHA-1), last 6 of the 8 published digits.
func TestCodeRFC6238(t *testing.T) {
	tests := map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	}
	for unix, want := range tests {
		if got := mustCode(t, Step(time.Unix(unix, 0))); got != want {
			t.Errorf("time %d: got %s, want %s", unix, got, want)
		}
	}
}

// RFC 4226 Appendix D.
func TestCodeRFC4226(t *testing.T) {
	want := []string{
		"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489",
	}
	for step, w := range want {
		if got := mustCode(t, int64(step)); got != w {
			t.Errorf("step %d: got %s, want %s", step, got, w)
		}
	}
}

func TestCodeErrors(t *testing.T) {
	if _, err := Code(make([]byte, MinSecretSize-1), 1); !errors.Is(err, ErrInvalidSecret) {
		t.Errorf("short secret: got %v", err)
	}
	if _, err := Code(rfcSecret, -1); !errors.Is(err, ErrInvalidStep) {
		t.Errorf("negative step: got %v", err)
	}
}

func TestValidateWindow(t *testing.T) {
	now := time.Unix(1234567890, 0)
	for delta := int64(-2); delta <= 2; delta++ {
		want := Step(now) + delta
		got, err := Validate(rfcSecret, mustCode(t, want), now, 0)
		if delta == -2 || delta == 2 {
			if !errors.Is(err, ErrInvalidCode) {
				t.Errorf("delta %d: got %v, want ErrInvalidCode", delta, err)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("delta %d: got (%d, %v), want %d", delta, got, err, want)
		}
	}
}

func TestValidateRejectsReuse(t *testing.T) {
	now := time.Unix(1234567890, 0)
	current := mustCode(t, Step(now))
	used, err := Validate(rfcSecret, current, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(rfcSecret, current, now, used); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("reused code: got %v", err)
	}
	if _, err := Validate(rfcSecret, mustCode(t, used-1), now, used); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("older code: got %v", err)
	}
	if got, err := Validate(rfcSecret, mustCode(t, used+1), now, used); err != nil || got != used+1 {
		t.Errorf("newer code: got (%d, %v)", got, err)
	}
}

func TestValidateMalformed(t *testing.T) {
	now := time.Unix(1234567890, 0)
	for _, input := range []string{"", "5924", "0059240", " 005924", "005924 ", "005 24", "00592a", "-05924", "００５９２４"} {
		if _, err := Validate(rfcSecret, input, now, 0); !errors.Is(err, ErrInvalidCode) {
			t.Errorf("%q: got %v", input, err)
		}
	}
	if _, err := Validate(nil, "005924", now, 0); !errors.Is(err, ErrInvalidSecret) {
		t.Errorf("nil secret: got %v", err)
	}
}

func TestStepBoundaries(t *testing.T) {
	tests := map[int64]int64{-31: -2, -30: -1, -29: -1, -1: -1, 0: 0, 29: 0, 30: 1}
	for unix, want := range tests {
		if got := Step(time.Unix(unix, 0)); got != want {
			t.Errorf("time %d: got %d, want %d", unix, got, want)
		}
	}
}

func TestValidateBeforeEpoch(t *testing.T) {
	if _, err := Validate(rfcSecret, "755224", time.Unix(-3600, 0), -1000); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("got %v", err)
	}
}

func TestSecretRoundTrip(t *testing.T) {
	a, b := GenerateSecret(), GenerateSecret()
	if len(a) != SecretSize || bytes.Equal(a, b) {
		t.Fatal("secrets must be SecretSize bytes and differ")
	}
	got, err := DecodeSecret(EncodeSecret(a))
	if err != nil || !bytes.Equal(got, a) {
		t.Errorf("round trip: got (%x, %v)", got, err)
	}
	for _, s := range []string{"", "not base32!", EncodeSecret(make([]byte, MinSecretSize-1)), EncodeSecret(a) + "A", EncodeSecret(a) + "\n", strings.ToLower(EncodeSecret(rfcSecret))} {
		if _, err := DecodeSecret(s); !errors.Is(err, ErrInvalidSecret) {
			t.Errorf("%q: got %v", s, err)
		}
	}
}

func TestURI(t *testing.T) {
	raw, err := URI("Acme & Co", "user+1@example.com", rfcSecret)
	if err != nil {
		t.Fatal(err)
	}
	want := "otpauth://totp/Acme%20%26%20Co:user%2B1%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme%20%26%20Co&algorithm=SHA1&digits=6&period=30"
	if raw != want {
		t.Errorf("got  %s\nwant %s", raw, want)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("issuer") != "Acme & Co" || u.Path != "/Acme & Co:user+1@example.com" {
		t.Errorf("parsed issuer %q, path %q", u.Query().Get("issuer"), u.Path)
	}
}

func TestURIErrors(t *testing.T) {
	for _, l := range [][2]string{{"", "a"}, {"a", ""}, {" ", "a"}, {"a:b", "c"}, {"a", "b:c"}} {
		if _, err := URI(l[0], l[1], rfcSecret); !errors.Is(err, ErrInvalidLabel) {
			t.Errorf("%q: got %v", l, err)
		}
	}
	if _, err := URI("a", "b", nil); !errors.Is(err, ErrInvalidSecret) {
		t.Errorf("nil secret: got %v", err)
	}
}

func FuzzValidate(f *testing.F) {
	f.Add(rfcSecret, "005924", int64(1234567890), int64(0))
	f.Add([]byte{}, "", int64(-1), int64(-1))
	f.Fuzz(func(t *testing.T, secret []byte, input string, unix, last int64) {
		now := time.Unix(unix, 0)
		step, err := Validate(secret, input, now, last)
		if err != nil {
			return
		}
		if step <= last || step < Step(now)-1 || step > Step(now)+1 {
			t.Fatalf("accepted step %d outside the allowed range", step)
		}
	})
}
