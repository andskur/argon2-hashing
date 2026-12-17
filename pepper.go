package argon2

import (
	"crypto/hmac"
	"crypto/sha256"
)

// validatePepper validates a Pepper configuration.
func validatePepper(p *Pepper) error {
	if p == nil {
		return nil
	}
	if !isValidPepperID(p.ID) || len(p.Key) < 32 {
		return ErrInvalidParams
	}
	for id, key := range p.Previous {
		if !isValidPepperID(id) || id == p.ID || len(key) < 32 {
			return ErrInvalidParams
		}
	}
	return nil
}

// hmacPepper computes HMAC-SHA256(key, password) as the pre-hashed Argon2 input.
func hmacPepper(key []byte, password string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(password))
	return mac.Sum(nil)
}

// applyPepperWrite applies the configured pepper to password for hashing.
func applyPepperWrite(p *Pepper, password string) (pepperID string, input []byte, err error) {
	if p == nil {
		return "", []byte(password), nil
	}
	return p.ID, hmacPepper(p.Key, password), nil
}

// applyPepperRead resolves the pepper input for verifying a stored hash.
func applyPepperRead(p *Pepper, requirePepper bool, pepperID string, password string) ([]byte, error) {
	if pepperID == "" {
		if requirePepper {
			return nil, ErrPepperRequired
		}
		return []byte(password), nil
	}
	if p == nil {
		return nil, ErrUnknownPepper
	}
	if pepperID == p.ID {
		return hmacPepper(p.Key, password), nil
	}
	if key, ok := p.Previous[pepperID]; ok {
		return hmacPepper(key, password), nil
	}
	return nil, ErrUnknownPepper
}

// pepperNeedsRehash reports whether a hash's pepper status differs from the
// configured Pepper and RequirePepper policy.
func pepperNeedsRehash(p *Pepper, requirePepper bool, pepperID string) bool {
	if p == nil {
		return pepperID != "" || requirePepper
	}
	return pepperID != p.ID
}

func isValidPepperID(id string) bool {
	if len(id) < 1 || len(id) > 16 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isHyphen := c == '-'
		if !isLower && !isDigit && !isHyphen {
			return false
		}
	}
	return true
}
