package config

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/arkade-os/emulator/internal/application"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/viper"
)

const (
	SecretKey                = "SECRET_KEY"
	DeprecatedKeys           = "DEPRECATED_KEYS"
	DeprecatedKeysValidUntil = "DEPRECATED_KEYS_VALID_UNTIL"
	DeprecatedPubKeys        = "DEPRECATED_PUBKEYS"
	Port                     = "PORT"
	LogLevel                 = "LOG_LEVEL"
	ArkdURL                  = "ARKD_URL"
	ArkdIndexerURL           = "ARKD_INDEXER_URL"
	ComputeLimits            = "COMPUTE_LIMITS"
)

var (
	defaultPort     = uint32(7073)
	defaultLogLevel = log.DebugLevel
)

type Config struct {
	CurrentKey               *btcec.PrivateKey
	DeprecatedKeys           []*btcec.PrivateKey
	DeprecatedKeysValidUntil *time.Time
	DeprecatedPubKeys        []*btcec.PublicKey
	Port                     uint32
	ArkdURL                  string
	ArkdIndexerURL           string
	ComputeLimits            arkade.ComputeLimits
}

func LoadConfig() (*Config, error) {
	viper.SetEnvPrefix("EMULATOR")
	viper.AutomaticEnv()

	viper.SetDefault(Port, defaultPort)
	viper.SetDefault(LogLevel, defaultLogLevel)

	currentKey, err := parsePrivateKey(viper.GetString(SecretKey), "secret key")
	if err != nil {
		return nil, err
	}

	var deprecatedKeys []*btcec.PrivateKey
	// keyed by x-only public key: d and n-d sign for the same one
	seenKeys := map[string]struct{}{
		string(schnorr.SerializePubKey(currentKey.PubKey())): {},
	}
	deprecatedKeyHex := viper.GetString(DeprecatedKeys)
	if deprecatedKeyHex != "" {
		for keyHex := range strings.SplitSeq(deprecatedKeyHex, ",") {
			deprecatedKey, err := parsePrivateKey(keyHex, "deprecated key")
			if err != nil {
				return nil, err
			}
			keyID := string(schnorr.SerializePubKey(deprecatedKey.PubKey()))
			if _, ok := seenKeys[keyID]; ok {
				return nil, fmt.Errorf("duplicate deprecated key")
			}
			seenKeys[keyID] = struct{}{}
			deprecatedKeys = append(deprecatedKeys, deprecatedKey)
		}
	}
	deprecatedPubKeys, err := parseDeprecatedPubKeys(
		viper.GetString(DeprecatedPubKeys), append([]*btcec.PrivateKey{currentKey}, deprecatedKeys...),
	)
	if err != nil {
		return nil, err
	}

	logLevel := viper.GetInt(LogLevel)
	log.SetLevel(log.Level(logLevel))

	computeLimits, err := parseComputeLimits(viper.GetString(ComputeLimits))
	if err != nil {
		return nil, err
	}

	var deprecatedKeysValidUntil *time.Time
	if raw := viper.GetString(DeprecatedKeysValidUntil); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return nil, fmt.Errorf("invalid %s, want RFC3339 timestamp: %w", DeprecatedKeysValidUntil, err)
		}
		deprecatedKeysValidUntil = &t
	}

	cfg := &Config{
		CurrentKey:               currentKey,
		DeprecatedKeys:           deprecatedKeys,
		DeprecatedKeysValidUntil: deprecatedKeysValidUntil,
		DeprecatedPubKeys:        deprecatedPubKeys,
		Port:                     viper.GetUint32(Port),
		ArkdURL:                  viper.GetString(ArkdURL),
		ArkdIndexerURL:           viper.GetString(ArkdIndexerURL),
		ComputeLimits:            computeLimits,
	}
	if cfg.ArkdURL == "" {
		return nil, fmt.Errorf("missing arkd url")
	}
	// if unset, default to the same endpoint as arkd
	if cfg.ArkdIndexerURL == "" {
		cfg.ArkdIndexerURL = cfg.ArkdURL
	}
	return cfg, nil
}

// parseComputeLimits builds the per-input opcode compute brake from the
// EMULATOR_COMPUTE_LIMITS override, applied on top of the engine defaults. The
// override is a comma-separated list of OPCODE=limit pairs, e.g.
// "OP_ECPAIRING=8,OP_MODEXP=128"; an empty value yields the defaults unchanged.
// It errors on an unknown opcode name, a non-integer limit, or a negative
// limit.
func parseComputeLimits(raw string) (arkade.ComputeLimits, error) {
	limits := arkade.DefaultComputeLimits()
	if strings.TrimSpace(raw) == "" {
		return limits, nil
	}

	for pair := range strings.SplitSeq(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			return nil, fmt.Errorf(
				"invalid empty compute limit override in %q", raw)
		}
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, fmt.Errorf(
				"invalid compute limit override %q, want OPCODE=limit", pair)
		}
		name = strings.TrimSpace(name)
		op, ok := arkade.OpcodeByName[name]
		if !ok {
			return nil, fmt.Errorf("unknown opcode %q in compute limits", name)
		}
		value = strings.TrimSpace(value)
		if value == "" {
			delete(limits, op)
			continue
		}
		limit, err := strconv.Atoi(value)
		if err != nil {
			return nil, fmt.Errorf("invalid limit for opcode %q: %w", name, err)
		}
		limits[op] = limit
	}

	if err := limits.Validate(); err != nil {
		return nil, err
	}
	return limits, nil
}

func parsePrivateKey(keyHex, name string) (*btcec.PrivateKey, error) {
	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", name, err)
	}
	if len(keyBytes) != 32 {
		return nil, fmt.Errorf("invalid %s length", name)
	}
	var keyBytes32 [32]byte
	copy(keyBytes32[:], keyBytes)

	var scalar btcec.ModNScalar
	if scalar.SetBytes(&keyBytes32) != 0 || scalar.IsZero() {
		return nil, fmt.Errorf("invalid %s", name)
	}

	key, _ := btcec.PrivKeyFromBytes(keyBytes)
	if key == nil {
		return nil, fmt.Errorf("invalid %s", name)
	}
	return key, nil
}

// parseDeprecatedPubKeys parses comma-separated compressed public keys, none
// sharing an x-only key with configured, as signer upgrades compare x-only keys.
func parseDeprecatedPubKeys(raw string, configured []*btcec.PrivateKey) ([]*btcec.PublicKey, error) {
	if raw == "" {
		return nil, nil
	}
	seen := make(map[string]struct{})
	for _, key := range configured {
		seen[string(schnorr.SerializePubKey(key.PubKey()))] = struct{}{}
	}
	var keys []*btcec.PublicKey
	for keyHex := range strings.SplitSeq(raw, ",") {
		keyBytes, err := hex.DecodeString(keyHex)
		if err != nil || len(keyBytes) != btcec.PubKeyBytesLenCompressed {
			return nil, fmt.Errorf("invalid deprecated pubkey %q, want 33-byte compressed hex", keyHex)
		}
		key, err := btcec.ParsePubKey(keyBytes)
		if err != nil {
			return nil, fmt.Errorf("invalid deprecated pubkey %q: %w", keyHex, err)
		}
		id := string(schnorr.SerializePubKey(key))
		if _, ok := seen[id]; ok {
			return nil, fmt.Errorf("duplicate deprecated pubkey %s", keyHex)
		}
		seen[id] = struct{}{}
		keys = append(keys, key)
	}
	return keys, nil
}

func (c *Config) AppService(ctx context.Context, version string) (application.Service, error) {
	return application.New(
		ctx, version, c.CurrentKey, c.DeprecatedKeys, c.DeprecatedKeysValidUntil, c.DeprecatedPubKeys,
		c.ArkdURL, c.ArkdIndexerURL, c.ComputeLimits,
	)
}
