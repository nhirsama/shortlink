package app

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	passwordHashAlgorithm  = "pbkdf2-sha256"
	passwordHashVersion    = 1
	passwordHashIterations = 600_000
	passwordSaltLength     = 16
	passwordKeyLength      = 32
	minimumPasswordLength  = 12
	maximumPasswordLength  = 128
	minimumUsernameLength  = 3
	maximumUsernameLength  = 32
)

var (
	errInvalidUsername     = errors.New("username must contain 3 to 32 ASCII letters, numbers, underscores, dots, or hyphens")
	errInvalidPassword     = errors.New("password must contain 12 to 128 bytes")
	errInvalidPasswordHash = errors.New("invalid password hash")
)

func normalizeUsername(raw string) (string, error) {
	username := strings.ToLower(strings.TrimSpace(raw))
	if len(username) < minimumUsernameLength || len(username) > maximumUsernameLength {
		return "", errInvalidUsername
	}
	for _, character := range username {
		if !((character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			character == '_' || character == '.' || character == '-') {
			return "", errInvalidUsername
		}
	}
	return username, nil
}

func validatePassword(password string) error {
	if len(password) < minimumPasswordLength || len(password) > maximumPasswordLength {
		return errInvalidPassword
	}
	return nil
}

func hashPassword(password string) (string, error) {
	if err := validatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, passwordSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordHashIterations, passwordKeyLength)
	if err != nil {
		return "", fmt.Errorf("derive password hash: %w", err)
	}
	return fmt.Sprintf("%s$v=%d$i=%d$%s$%s",
		passwordHashAlgorithm,
		passwordHashVersion,
		passwordHashIterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

func verifyPassword(encodedHash, password string) (bool, error) {
	if err := validatePassword(password); err != nil {
		return false, err
	}
	iterations, salt, expected, err := parsePasswordHash(encodedHash)
	if err != nil {
		return false, err
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(expected))
	if err != nil {
		return false, fmt.Errorf("derive password hash: %w", err)
	}
	return subtle.ConstantTimeCompare(expected, derived) == 1, nil
}

func parsePasswordHash(encodedHash string) (int, []byte, []byte, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 5 || parts[0] != passwordHashAlgorithm || parts[1] != "v="+strconv.Itoa(passwordHashVersion) {
		return 0, nil, nil, errInvalidPasswordHash
	}
	iterationText, found := strings.CutPrefix(parts[2], "i=")
	if !found {
		return 0, nil, nil, errInvalidPasswordHash
	}
	iterations, err := strconv.Atoi(iterationText)
	if err != nil || iterations != passwordHashIterations {
		return 0, nil, nil, errInvalidPasswordHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) != passwordSaltLength {
		return 0, nil, nil, errInvalidPasswordHash
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(expected) != passwordKeyLength {
		return 0, nil, nil, errInvalidPasswordHash
	}
	return iterations, salt, expected, nil
}
