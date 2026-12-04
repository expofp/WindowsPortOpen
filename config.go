package main

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	configFile = "config.json"
	stateFile  = "state.json"
	logFile    = "WindowsPortOpen.log"

	defaultPort     = 22912
	defaultRuleName = "TRUSTED_IPS"
)

// Config lives in config.json next to the executable.
type Config struct {
	Port           int    `json:"port"`
	Path           string `json:"path"`
	HTTPS          bool   `json:"https"`
	PasswordHash   string `json:"password_hash"`
	RuleName       string `json:"rule_name"`
	DefaultExpiry  string `json:"default_expiry"`
	MaxFailures    int    `json:"max_failures"`
	LockoutMinutes int    `json:"lockout_minutes"`
}

func DefaultConfig() *Config {
	return &Config{
		Port:           defaultPort,
		Path:           "/",
		HTTPS:          true,
		RuleName:       defaultRuleName,
		DefaultExpiry:  "7d",
		MaxFailures:    5,
		LockoutMinutes: 15,
	}
}

var ruleNameRe = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,100}$`)

var urlPathRe = regexp.MustCompile(`^/[A-Za-z0-9._~\-/]{0,200}$`)

// normalizeURLPath turns "secret", "/secret/" etc. into "/secret".
func normalizeURLPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if t := strings.TrimRight(p, "/"); t != "" {
		p = t
	} else {
		p = "/"
	}
	if !urlPathRe.MatchString(p) || strings.Contains(p, "//") || strings.Contains(p+"/", "/./") || strings.Contains(p+"/", "/../") {
		return "", fmt.Errorf("path %q: use letters, digits and . _ ~ - / only, e.g. /jasl128sadbpaisdjbs", p)
	}
	return p, nil
}

// NewConfig is the config for a fresh install: defaults plus a random path.
func NewConfig() (*Config, error) {
	c := DefaultConfig()
	p, err := randomURLPath()
	if err != nil {
		return nil, err
	}
	c.Path = p
	return c, nil
}

// randomURLPath returns a hard-to-guess path like /k3v9q0w2m8x1c7z4b6n5.
func randomURLPath() (string, error) {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return "/" + string(b), nil
}

func (c *Config) Validate() error {
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("port %d is out of range 1-65535", c.Port)
	}
	p, err := normalizeURLPath(c.Path)
	if err != nil {
		return err
	}
	c.Path = p
	if !ruleNameRe.MatchString(c.RuleName) {
		return fmt.Errorf("rule_name %q: use only letters, digits, '_', '-', '.'", c.RuleName)
	}
	if c.RuleName == listenerRuleName {
		return fmt.Errorf("rule_name %q is reserved", c.RuleName)
	}
	if _, ok := FindExpiry(c.DefaultExpiry); !ok {
		return fmt.Errorf("default_expiry %q: must be one of %s", c.DefaultExpiry, expiryKeys())
	}
	if c.MaxFailures < 1 {
		return errors.New("max_failures must be at least 1")
	}
	if c.LockoutMinutes < 1 {
		return errors.New("lockout_minutes must be at least 1")
	}
	return nil
}

// LoadConfig reads config.json. Missing fields keep their defaults. A missing
// file returns an error wrapping fs.ErrNotExist.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := DefaultConfig()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func (c *Config) Scheme() string {
	if c.HTTPS {
		return "https"
	}
	return "http"
}

func (c *Config) Save(path string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(data, '\n'))
}

// Password hashing: PBKDF2-HMAC-SHA256, stored as
// "pbkdf2-sha256$<iterations>$<salt b64>$<hash b64>".
const pbkdf2Iterations = 300_000

func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

func VerifyPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > 10_000_000 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	want, err2 := enc.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

func checkPasswordStrength(p string) error {
	if len([]rune(p)) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	return nil
}

// ExpiryOption is one of the choices offered on the page.
type ExpiryOption struct {
	Key      string
	Label    string
	Duration time.Duration // 0 = permanent
}

var ExpiryOptions = []ExpiryOption{
	{"7d", "7 days", 7 * 24 * time.Hour},
	{"30d", "30 days", 30 * 24 * time.Hour},
	{"1y", "1 year", 365 * 24 * time.Hour},
	{"permanent", "Permanent", 0},
}

func FindExpiry(key string) (ExpiryOption, bool) {
	for _, o := range ExpiryOptions {
		if o.Key == key {
			return o, true
		}
	}
	return ExpiryOption{}, false
}

func expiryKeys() string {
	keys := make([]string, len(ExpiryOptions))
	for i, o := range ExpiryOptions {
		keys[i] = o.Key
	}
	return strings.Join(keys, ", ")
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}
