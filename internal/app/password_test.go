package app

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeUsername(t *testing.T) {
	tests := []struct {
		input string
		want  string
		valid bool
	}{
		{input: "  Alice.Admin-1  ", want: "alice.admin-1", valid: true},
		{input: "ab", valid: false},
		{input: strings.Repeat("a", maximumUsernameLength+1), valid: false},
		{input: "user@example", valid: false},
		{input: "用户123", valid: false},
	}
	for _, test := range tests {
		got, err := normalizeUsername(test.input)
		if test.valid {
			if err != nil || got != test.want {
				t.Errorf("normalizeUsername(%q) = (%q, %v), want (%q, nil)", test.input, got, err, test.want)
			}
		} else if !errors.Is(err, errInvalidUsername) {
			t.Errorf("normalizeUsername(%q) error = %v, want errInvalidUsername", test.input, err)
		}
	}
}

func TestValidatePasswordUsesByteLength(t *testing.T) {
	if err := validatePassword(strings.Repeat("a", minimumPasswordLength)); err != nil {
		t.Fatalf("minimum length password: %v", err)
	}
	if !errors.Is(validatePassword(strings.Repeat("a", minimumPasswordLength-1)), errInvalidPassword) {
		t.Fatal("short password did not return errInvalidPassword")
	}
	if !errors.Is(validatePassword(strings.Repeat("界", 43)), errInvalidPassword) {
		t.Fatal("129-byte password did not return errInvalidPassword")
	}
}

func TestPasswordHashLifecycle(t *testing.T) {
	password := "correct horse battery staple"
	first, err := hashPassword(password)
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	second, err := hashPassword(password)
	if err != nil {
		t.Fatalf("hashPassword second salt: %v", err)
	}
	if first == second {
		t.Fatal("hashPassword reused a salt")
	}

	matched, err := verifyPassword(first, password)
	if err != nil || !matched {
		t.Fatalf("verifyPassword(correct) = (%t, %v)", matched, err)
	}
	matched, err = verifyPassword(first, "incorrect password value")
	if err != nil || matched {
		t.Fatalf("verifyPassword(incorrect) = (%t, %v)", matched, err)
	}
}

func TestPasswordHashRejectsInvalidInput(t *testing.T) {
	if _, err := hashPassword("too-short"); !errors.Is(err, errInvalidPassword) {
		t.Fatalf("hashPassword error = %v, want errInvalidPassword", err)
	}
	invalidHashes := []string{
		"",
		"pbkdf2-sha256$v=2$i=600000$c2FsdA$aGFzaA",
		"pbkdf2-sha256$v=1$i=1$c2FsdA$aGFzaA",
		"pbkdf2-sha256$v=1$i=600000$not-base64$not-base64",
	}
	for _, encoded := range invalidHashes {
		if _, err := verifyPassword(encoded, "a sufficiently long password"); !errors.Is(err, errInvalidPasswordHash) {
			t.Errorf("verifyPassword(%q) error = %v, want errInvalidPasswordHash", encoded, err)
		}
	}
	hash, err := hashPassword("a sufficiently long password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyPassword(hash, "short"); !errors.Is(err, errInvalidPassword) {
		t.Fatalf("verifyPassword short password error = %v, want errInvalidPassword", err)
	}
}
