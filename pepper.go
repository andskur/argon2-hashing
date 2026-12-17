package argon2

// validatePepper validates a Pepper configuration.
// Full pepper HMAC-SHA256 support is implemented in SF-319.
func validatePepper(p *Pepper) error {
	if p == nil {
		return nil
	}
	if !isValidPepperID(p.ID) || len(p.Key) < 32 {
		return ErrInvalidParams
	}
	for id, key := range p.Previous {
		if !isValidPepperID(id) || len(key) < 32 {
			return ErrInvalidParams
		}
	}
	return nil
}

// applyPepperWrite applies the configured pepper to password for hashing.
// Full pepper HMAC-SHA256 support is implemented in SF-319.
func applyPepperWrite(p *Pepper, password string) (pepperID string, input []byte, err error) {
	if p == nil {
		return "", []byte(password), nil
	}
	return "", nil, ErrInvalidParams
}

// applyPepperRead resolves the pepper input for verifying a stored hash.
// Full pepper HMAC-SHA256 support is implemented in SF-319.
func applyPepperRead(p *Pepper, requirePepper bool, pepperID string, password string) ([]byte, error) {
	if pepperID != "" {
		return nil, ErrUnknownPepper
	}
	if requirePepper {
		return nil, ErrPepperRequired
	}
	return []byte(password), nil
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
