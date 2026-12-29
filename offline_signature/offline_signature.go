// Package offline_signature implements the I2P OfflineSignature common data structure
// according to specification version 0.9.71.
//
// OfflineSignature provides enhanced security for I2P destinations by enabling the use
// of short-lived transient signing keys while keeping the long-term destination signing
// key offline. This structure is used in LeaseSet2Header, streaming, and I2CP protocols.
//
// Key features:
//   - Transient signing keys with expiration timestamps
//   - Offline generation for enhanced security
//   - Signature verification using destination's long-term key
//   - Complete I2P specification 0.9.71 compliance
//
// # RedDSA (type 11)
//
// CreateOfflineSignature supports Ed25519, Ed25519ph, RedDSA, and
// ECDSA-P256/P384/P521 destination types.
//
// RedDSA signing and verification are delegated to github.com/go-i2p/crypto/red25519,
// which implements the scheme in the I2P Red25519 specification: SIGN draws 80 random
// bytes so every signature differs, and VERIFY uses the domain-separated HStar
// challenge with the cofactor equation. RedDSA verification is therefore NOT the same
// as Ed25519 verification, even though both keys are Ed25519 curve points.
//
// Because CreateOfflineSignature takes a crypto.Signer, a type 11 destination key must
// be supplied as an ed25519.PrivateKey; it is converted with the spec's
// CONVERT_ED25519_PRIVATE before signing. Callers that already hold a blinded or
// natively generated Red25519 scalar should sign externally and construct the result
// with NewOfflineSignature().
//
// Specification: https://geti2p.net/spec/common-structures#offlinesignature
// Introduced: I2P version 0.9.38 (Proposal 123)
package offline_signature

import (
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"time"

	// Register SHA-256, SHA-384, SHA-512 so crypto.SHA*.New() works at runtime.
	_ "crypto/sha256"
	_ "crypto/sha512"

	"github.com/go-i2p/crypto/dsa"
	cryptoecdsa "github.com/go-i2p/crypto/ecdsa"
	cryptoed25519 "github.com/go-i2p/crypto/ed25519"
	cryptorand "github.com/go-i2p/crypto/rand"
	"github.com/go-i2p/crypto/red25519"
	cryptotypes "github.com/go-i2p/crypto/types"

	"github.com/go-i2p/common/data"
	"github.com/go-i2p/common/signature"
	"github.com/go-i2p/crypto/ed25519ph"
	"github.com/go-i2p/logger"
)

var (
	// ErrInsufficientData indicates that there is not enough data to parse the complete OfflineSignature.
	ErrInsufficientData = errors.New("insufficient data for offline signature")

	// ErrUnknownSignatureType indicates that the signature type is not recognized or supported.
	ErrUnknownSignatureType = errors.New("unknown or unsupported signature type")

	// ErrExpiredOfflineSignature indicates that the offline signature has passed its expiration time.
	ErrExpiredOfflineSignature = errors.New("offline signature has expired")
)

// ReadOfflineSignature parses an OfflineSignature from raw byte data according to I2P specification 0.9.71.
//
// This function extracts the expiration timestamp, transient signing public key type and data,
// and the signature created by the destination's long-term signing key. The destinationSigType
// parameter is required to determine the correct signature length.
//
// Parameters:
//   - data: Raw byte slice containing the OfflineSignature data
//   - destinationSigType: Signature type of the destination (required for signature length calculation)
//
// Returns:
//   - OfflineSignature: Parsed offline signature structure
//   - remainder: Remaining bytes after the OfflineSignature
//   - error: nil on success, error describing the parsing failure otherwise
//
// The function validates:
//   - Minimum data length requirements
//   - Known signature type for transient key
//   - Known signature type for destination
//   - Sufficient data for complete structure
//
// Example usage:
//
//	offlineSig, remainder, err := ReadOfflineSignature(data, signature.SIGNATURE_TYPE_EDDSA_SHA512_ED25519)
//	if err != nil {
//	    log.Fatal("Failed to parse offline signature:", err)
//	}
func ReadOfflineSignature(data []byte, destinationSigType uint16) (OfflineSignature, []byte, error) {
	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "ReadOfflineSignature", "data_len": len(data), "dest_sig_type": destinationSigType}).Debug("Reading offline signature")
	var offlineSig OfflineSignature

	if err := validateMinimumOfflineSignatureData(len(data)); err != nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "ReadOfflineSignature"}).Error(err.Error())
		return offlineSig, data, err
	}

	expires, sigtype, rem := parseOfflineSignatureHeader(data)
	offlineSig.expires = expires
	offlineSig.sigtype = sigtype

	// Spec (Date): "If the number is 0, the date is undefined or null." A zero
	// transient-key expiry is therefore not a framing error, so the inbound path
	// logs rather than rejects (NewOfflineSignature/ValidateStructure enforce it
	// for records this library produces). Callers that need the strict check
	// should call ValidateStructure() on a parsed value.
	if expires == 0 {
		log.WithFields(logger.Fields{
			"pkg":  "offline_signature",
			"func": "ReadOfflineSignature",
		}).Warn("OfflineSignature has a zero (undefined) expires timestamp; call ValidateStructure() to enforce the outbound rule")
	}

	transientKeySize, err := validateTransientKeyType(sigtype)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "ReadOfflineSignature", "sigtype": sigtype}).Error(err.Error())
		return offlineSig, data, err
	}

	if err := validateTransientKeyData(len(rem), transientKeySize); err != nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "ReadOfflineSignature"}).Error(err.Error())
		return offlineSig, data, err
	}

	transientKey, rem := extractTransientPublicKey(rem, transientKeySize)
	offlineSig.transientPublicKey = transientKey

	signatureSize, err := validateDestinationSignatureType(destinationSigType)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "ReadOfflineSignature", "dest_sig_type": destinationSigType}).Error(err.Error())
		return offlineSig, data, err
	}

	if err := validateSignatureData(len(rem), signatureSize); err != nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "ReadOfflineSignature"}).Error(err.Error())
		return offlineSig, data, err
	}

	signature, remainder := extractSignature(rem, signatureSize)
	offlineSig.signature = signature
	offlineSig.destinationSigType = destinationSigType

	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "ReadOfflineSignature", "expires": offlineSig.expires, "sigtype": offlineSig.sigtype}).Debug("Successfully read offline signature")
	return offlineSig, remainder, nil
}

// validateMinimumOfflineSignatureData validates that data has sufficient bytes for header fields.
// Returns error if data is too short for expires and sigtype fields.
func validateMinimumOfflineSignatureData(dataLen int) error {
	minSize := EXPIRES_SIZE + SIGTYPE_SIZE
	if dataLen < minSize {
		return fmt.Errorf("%w: need at least %d bytes, got %d",
			ErrInsufficientData, minSize, dataLen)
	}
	return nil
}

// parseOfflineSignatureHeader parses the expires timestamp and transient signature type from data.
// Returns expires, sigtype, and remaining data after header extraction.
func parseOfflineSignatureHeader(data []byte) (uint32, uint16, []byte) {
	expires := binary.BigEndian.Uint32(data[0:4])
	sigtype := binary.BigEndian.Uint16(data[4:6])
	return expires, sigtype, data[EXPIRES_SIZE+SIGTYPE_SIZE:]
}

// validateTransientKeyType validates the transient signature type and returns its key size.
// Returns error if the signature type is unknown or unsupported.
func validateTransientKeyType(sigtype uint16) (int, error) {
	transientKeySize := SigningPublicKeySize(sigtype)
	if transientKeySize == 0 {
		return 0, fmt.Errorf("%w: transient key type %d",
			ErrUnknownSignatureType, sigtype)
	}
	return transientKeySize, nil
}

// validateTransientKeyData validates that sufficient data exists for the transient public key.
// Returns error if insufficient data remains for the key.
func validateTransientKeyData(dataLen, transientKeySize int) error {
	if dataLen < transientKeySize {
		return fmt.Errorf("%w: need %d bytes for transient key, got %d",
			ErrInsufficientData, transientKeySize, dataLen)
	}
	return nil
}

// extractTransientPublicKey extracts the transient public key from data.
// Returns the key bytes and remaining data after extraction.
func extractTransientPublicKey(data []byte, transientKeySize int) ([]byte, []byte) {
	transientPublicKey := make([]byte, transientKeySize)
	copy(transientPublicKey, data[:transientKeySize])
	return transientPublicKey, data[transientKeySize:]
}

// validateDestinationSignatureType validates the destination signature type and returns its signature size.
// Returns error if the signature type is unknown or unsupported.
func validateDestinationSignatureType(destinationSigType uint16) (int, error) {
	signatureSize := SignatureSize(destinationSigType)
	if signatureSize == 0 {
		return 0, fmt.Errorf("%w: destination signature type %d",
			ErrUnknownSignatureType, destinationSigType)
	}
	return signatureSize, nil
}

// validateSignatureData validates that sufficient data exists for the signature.
// Returns error if insufficient data remains for the signature.
func validateSignatureData(dataLen, signatureSize int) error {
	if dataLen < signatureSize {
		return fmt.Errorf("%w: need %d bytes for signature, got %d",
			ErrInsufficientData, signatureSize, dataLen)
	}
	return nil
}

// extractSignature extracts the signature from data.
// Returns the signature bytes and remaining data after extraction.
func extractSignature(data []byte, signatureSize int) ([]byte, []byte) {
	signature := make([]byte, signatureSize)
	copy(signature, data[:signatureSize])
	return signature, data[signatureSize:]
}

// NewOfflineSignature creates a new OfflineSignature from raw components.
// This is a convenience constructor for creating OfflineSignature structures programmatically.
//
// Parameters:
//   - expires: Unix timestamp (seconds since epoch) when the transient key expires
//   - transientSigType: Signature type of the transient signing key
//   - transientPublicKey: Raw bytes of the transient signing public key
//   - signature: Signature by the destination's long-term key
//   - destinationSigType: Signature type of the destination (for validation)
//
// Returns:
//   - OfflineSignature: Constructed offline signature structure
//   - error: nil on success, error if parameters are invalid
func NewOfflineSignature(expires uint32, transientSigType uint16, transientPublicKey []byte,
	signature []byte, destinationSigType uint16,
) (OfflineSignature, error) {
	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "NewOfflineSignature", "expires": expires, "transient_sig_type": transientSigType, "dest_sig_type": destinationSigType}).Debug("Creating new offline signature")
	// Reject zero expiration — ValidateStructure() enforces the same rule.
	if expires == 0 {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "NewOfflineSignature"}).Error("expires must be non-zero")
		return OfflineSignature{}, errors.New("expires must be non-zero")
	}

	// Validate transient signature type
	expectedKeySize := SigningPublicKeySize(transientSigType)
	if expectedKeySize == 0 {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "NewOfflineSignature", "transient_sig_type": transientSigType}).Error("Unknown transient key type")
		return OfflineSignature{}, fmt.Errorf("%w: transient key type %d",
			ErrUnknownSignatureType, transientSigType)
	}
	if len(transientPublicKey) != expectedKeySize {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "NewOfflineSignature", "expected": expectedKeySize, "got": len(transientPublicKey)}).Error("Transient public key size mismatch")
		return OfflineSignature{}, fmt.Errorf("transient public key size mismatch: expected %d, got %d",
			expectedKeySize, len(transientPublicKey))
	}

	// Validate destination signature type
	expectedSigSize := SignatureSize(destinationSigType)
	if expectedSigSize == 0 {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "NewOfflineSignature", "dest_sig_type": destinationSigType}).Error("Unknown destination signature type")
		return OfflineSignature{}, fmt.Errorf("%w: destination signature type %d",
			ErrUnknownSignatureType, destinationSigType)
	}
	if len(signature) != expectedSigSize {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "NewOfflineSignature", "expected": expectedSigSize, "got": len(signature)}).Error("Signature size mismatch")
		return OfflineSignature{}, fmt.Errorf("signature size mismatch: expected %d, got %d",
			expectedSigSize, len(signature))
	}

	// Make defensive copies of input slices to prevent caller mutation
	// from corrupting the struct's internal state, matching ReadOfflineSignature behavior.
	keyData := make([]byte, len(transientPublicKey))
	copy(keyData, transientPublicKey)
	sigData := make([]byte, len(signature))
	copy(sigData, signature)

	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "NewOfflineSignature"}).Debug("Successfully created offline signature")
	return OfflineSignature{
		expires:            expires,
		sigtype:            transientSigType,
		transientPublicKey: keyData,
		signature:          sigData,
		destinationSigType: destinationSigType,
	}, nil
}

// Expires returns the expiration timestamp as a uint32 (seconds since epoch).
// The timestamp rolls over in 2106.
func (o *OfflineSignature) Expires() uint32 {
	return o.expires
}

// ExpiresTime returns the expiration timestamp as a time.Time for convenience.
func (o *OfflineSignature) ExpiresTime() time.Time {
	return time.Unix(int64(o.expires), 0).UTC()
}

// TransientSigType returns the signature type of the transient signing public key.
func (o *OfflineSignature) TransientSigType() uint16 {
	return o.sigtype
}

// TransientPublicKey returns a copy of the transient signing public key bytes.
func (o *OfflineSignature) TransientPublicKey() []byte {
	keyCopy := make([]byte, len(o.transientPublicKey))
	copy(keyCopy, o.transientPublicKey)
	return keyCopy
}

// Signature returns a copy of the signature bytes created by the destination's long-term key.
func (o *OfflineSignature) Signature() []byte {
	sigCopy := make([]byte, len(o.signature))
	copy(sigCopy, o.signature)
	return sigCopy
}

// DestinationSigType returns the signature type of the destination (used for signature length).
func (o *OfflineSignature) DestinationSigType() uint16 {
	return o.destinationSigType
}

// IsExpired checks if the offline signature has passed its expiration time.
// Returns true if the current time is after the expiration timestamp.
func (o *OfflineSignature) IsExpired() bool {
	return time.Now().UTC().After(o.ExpiresTime())
}

// Bytes serializes the OfflineSignature to its wire format according to I2P specification 0.9.71.
//
// The serialized format is:
//   - 4 bytes: expires (big-endian uint32)
//   - 2 bytes: sigtype (big-endian uint16)
//   - variable: transient_public_key (length determined by sigtype)
//   - variable: signature (length determined by destination signature type)
//
// The returned bytes do NOT include the destination signature type (destinationSigType),
// which is contextual information inferred from the Destination that precedes this structure.
// When re-parsing the output via ReadOfflineSignature, callers must re-supply the
// destinationSigType parameter externally.
//
// Returns the complete binary representation suitable for network transmission or storage.
func (o *OfflineSignature) Bytes() []byte {
	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.Bytes"}).Debug("Serializing offline signature to bytes")
	totalSize := EXPIRES_SIZE + SIGTYPE_SIZE + len(o.transientPublicKey) + len(o.signature)
	result := make([]byte, totalSize)

	// Write expires (4 bytes, big-endian)
	binary.BigEndian.PutUint32(result[0:4], o.expires)

	// Write sigtype (2 bytes, big-endian)
	binary.BigEndian.PutUint16(result[4:6], o.sigtype)

	// Write transient public key
	offset := EXPIRES_SIZE + SIGTYPE_SIZE
	copy(result[offset:], o.transientPublicKey)
	offset += len(o.transientPublicKey)

	// Write signature
	copy(result[offset:], o.signature)

	return result
}

// Len returns the total byte length of the serialized OfflineSignature.
func (o *OfflineSignature) Len() int {
	return EXPIRES_SIZE + SIGTYPE_SIZE + len(o.transientPublicKey) + len(o.signature)
}

// String returns a human-readable representation of the OfflineSignature for debugging.
// Includes expiration time, signature types, and data lengths.
func (o *OfflineSignature) String() string {
	expiresTime := o.ExpiresTime()
	expired := ""
	if o.IsExpired() {
		expired = " [EXPIRED]"
	}

	return fmt.Sprintf(
		"OfflineSignature{expires: %d (%s)%s, transient_sigtype: %d, transient_key_len: %d, signature_len: %d, dest_sigtype: %d}",
		o.expires,
		expiresTime.Format(time.RFC3339),
		expired,
		o.sigtype,
		len(o.transientPublicKey),
		len(o.signature),
		o.destinationSigType,
	)
}

// ExpiresDate returns the expiration timestamp as an I2P Date (8 bytes).
// This converts the 4-byte timestamp to the 8-byte I2P Date format (milliseconds since epoch).
//
// Note: The 4-byte timestamp in OfflineSignature represents seconds, while I2P Date uses milliseconds.
// This function provides conversion for compatibility with other I2P date structures.
func (o *OfflineSignature) ExpiresDate() (*data.Date, error) {
	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.ExpiresDate", "expires": o.expires}).Debug("Converting expires to I2P Date")
	expiresTime := time.Unix(int64(o.expires), 0).UTC()
	return data.DateFromTime(expiresTime)
}

// ValidateStructure checks if the OfflineSignature has valid field sizes and types
// without checking whether it has expired. Use this when you need to inspect or log
// historical/expired offline signatures without treating expiration as an error.
//
// Checks performed:
//   - Signature is not nil
//   - Expiration timestamp is not zero (undefined)
//   - Transient signature type is known and supported
//   - Transient public key size matches expected size for its type
//   - Destination signature type is known and supported
//   - Signature size matches expected size for destination type
//
// Returns nil if validation passes, or a descriptive error if validation fails.
func (o *OfflineSignature) ValidateStructure() error {
	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.ValidateStructure"}).Debug("Validating offline signature structure")
	if o == nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.ValidateStructure"}).Error("offline signature is nil")
		return errors.New("offline signature is nil")
	}
	if o.expires == 0 {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.ValidateStructure"}).Error("offline signature has zero expiration timestamp")
		return errors.New("offline signature has zero expiration timestamp")
	}
	if err := validateTransientKeySize(o); err != nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.ValidateStructure"}).Error(err.Error())
		return err
	}
	if err := validateDestinationSigSize(o); err != nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.ValidateStructure"}).Error(err.Error())
		return err
	}
	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.ValidateStructure"}).Debug("Structure validation passed")
	return nil
}

// validateTransientKeySize checks that the transient public key has the expected
// size for its declared signature type.
func validateTransientKeySize(o *OfflineSignature) error {
	expectedKeySize := SigningPublicKeySize(o.sigtype)
	if expectedKeySize == 0 {
		return fmt.Errorf("%w: transient key type %d",
			ErrUnknownSignatureType, o.sigtype)
	}
	if len(o.transientPublicKey) != expectedKeySize {
		return fmt.Errorf("transient public key size mismatch: expected %d bytes, got %d bytes",
			expectedKeySize, len(o.transientPublicKey))
	}
	return nil
}

// validateDestinationSigSize checks that the signature has the expected size for
// the destination's declared signature type.
func validateDestinationSigSize(o *OfflineSignature) error {
	expectedSigSize := SignatureSize(o.destinationSigType)
	if expectedSigSize == 0 {
		return fmt.Errorf("%w: destination signature type %d",
			ErrUnknownSignatureType, o.destinationSigType)
	}
	if len(o.signature) != expectedSigSize {
		return fmt.Errorf("signature size mismatch: expected %d bytes, got %d bytes",
			expectedSigSize, len(o.signature))
	}
	return nil
}

// Validate checks if the OfflineSignature is properly initialized and not expired.
// This method calls ValidateStructure() for field validation and additionally checks
// that the signature has not passed its expiration time.
//
// Returns nil if validation passes, or a descriptive error if validation fails.
func (o *OfflineSignature) Validate() error {
	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.Validate"}).Debug("Validating offline signature")
	if err := o.ValidateStructure(); err != nil {
		return err
	}
	if o.IsExpired() {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.Validate", "expired_at": o.ExpiresTime().Format(time.RFC3339)}).Warn("Offline signature has expired")
		return fmt.Errorf("%w: expired at %s",
			ErrExpiredOfflineSignature,
			o.ExpiresTime().Format(time.RFC3339))
	}
	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.Validate"}).Debug("Validation passed")
	return nil
}

// IsValid returns true if the OfflineSignature is properly initialized and not expired.
// This is a convenience method that wraps Validate() for boolean checks.
//
// Example usage:
//
//	if !offlineSig.IsValid() {
//	    return errors.New("offline signature is invalid or expired")
//	}
func (o *OfflineSignature) IsValid() bool {
	return o.Validate() == nil
}

// SignedData returns the byte sequence that is covered by the destination's long-term
// signing key signature. Per the I2P specification:
//
//	"Signature of expires timestamp, transient sig type, and public key,
//	 by the destination public key."
//
// The returned byte layout is: expires(4) || sigtype(2) || transient_public_key(variable).
// This is the exact message that must be signed or verified.
func (o *OfflineSignature) SignedData() []byte {
	return computeSignedData(o.expires, o.sigtype, o.transientPublicKey)
}

// computeSignedData constructs the byte sequence to be signed or verified:
// expires(4) || sigtype(2) || transient_public_key(variable).
// This is the single source of truth for the signed data format, used by both
// SignedData() (method on existing OfflineSignature) and CreateOfflineSignature
// (construction of new OfflineSignatures).
func computeSignedData(expires uint32, sigtype uint16, transientPublicKey []byte) []byte {
	dataLen := EXPIRES_SIZE + SIGTYPE_SIZE + len(transientPublicKey)
	result := make([]byte, dataLen)
	binary.BigEndian.PutUint32(result[0:4], expires)
	binary.BigEndian.PutUint16(result[4:6], sigtype)
	copy(result[EXPIRES_SIZE+SIGTYPE_SIZE:], transientPublicKey)
	return result
}

// VerifySignature verifies the offline signature against the destination's long-term
// signing public key. This confirms that the destination authorized the transient key.
//
// Supported destination types:
//   - Ed25519 (type 7): standard Ed25519 verification
//   - Ed25519ph (type 8): prehashed Ed25519 verification
//   - RedDSA (type 11): verified with the spec's Red25519 VERIFY rule (HStar
//     challenge + cofactor equation), NOT plain Ed25519
//   - ECDSA-P256 (type 1), ECDSA-P384 (type 2), ECDSA-P521 (type 3): full ECDSA verification
//   - DSA-SHA1 (type 0): verification only, since old destinations still use it
//
// RSA types 4-6 return explicit "not supported" errors.
//
// NOTE: This function does NOT check expiration. A (true, nil) return means the
// cryptographic signature is valid, not that the transient key is still current.
// Call Validate() separately to reject expired structures.
//
// Returns (true, nil) if the signature is valid, (false, nil) if it is invalid,
// or (false, error) if verification cannot be performed (unsupported type, wrong key size).
func (o *OfflineSignature) VerifySignature(destinationPublicKey []byte) (bool, error) {
	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.VerifySignature", "dest_sig_type": o.destinationSigType, "pub_key_len": len(destinationPublicKey)}).Debug("Verifying offline signature")
	if err := o.ValidateStructure(); err != nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.VerifySignature"}).Error("Structural validation failed")
		return false, fmt.Errorf("structural validation failed: %w", err)
	}
	signedData := o.SignedData()
	valid, err := verifyWithDestinationType(o.destinationSigType, destinationPublicKey, signedData, o.signature)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.VerifySignature"}).Error(err.Error())
	} else {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "OfflineSignature.VerifySignature", "valid": valid}).Debug("Signature verification complete")
	}
	return valid, err
}

// verifyWithDestinationType dispatches signature verification based on destination type.
func verifyWithDestinationType(destSigType uint16, pubKey, message, sig []byte) (bool, error) {
	switch destSigType {
	case signature.SIGNATURE_TYPE_EDDSA_SHA512_ED25519:
		return verifyEd25519(pubKey, message, sig)
	case signature.SIGNATURE_TYPE_REDDSA_SHA512_ED25519:
		// RedDSA (type 11) is NOT verified as Ed25519. Per red25519.md §VERIFY the
		// challenge is c = HStar(Rbytes, vkBytes, m) — a domain-separated hash —
		// and the equation check uses the cofactor (multiply-by-8) form. Verification
		// is delegated to github.com/go-i2p/crypto/red25519, which implements that
		// rule; using ed25519.Verify here would reject valid RedDSA signatures and
		// accept signatures real routers reject.
		return verifyRedDSA(pubKey, message, sig)
	case signature.SIGNATURE_TYPE_EDDSA_SHA512_ED25519PH:
		return verifyEd25519ph(pubKey, message, sig)
	case signature.SIGNATURE_TYPE_ECDSA_SHA256_P256:
		return verifyECDSA(elliptic.P256(), crypto.SHA256, 32, pubKey, message, sig)
	case signature.SIGNATURE_TYPE_ECDSA_SHA384_P384:
		return verifyECDSA(elliptic.P384(), crypto.SHA384, 48, pubKey, message, sig)
	case signature.SIGNATURE_TYPE_ECDSA_SHA512_P521:
		return verifyECDSA(elliptic.P521(), crypto.SHA512, 66, pubKey, message, sig)
	case signature.SIGNATURE_TYPE_DSA_SHA1:
		return verifyDSA(pubKey, message, sig)
	case signature.SIGNATURE_TYPE_RSA_SHA256_2048,
		signature.SIGNATURE_TYPE_RSA_SHA384_3072,
		signature.SIGNATURE_TYPE_RSA_SHA512_4096:
		return false, fmt.Errorf("signature verification not implemented for legacy destination type %d", destSigType)
	default:
		return false, fmt.Errorf("signature verification not implemented for destination type %d", destSigType)
	}
}

// verifyECDSA verifies a raw (r||s) ECDSA signature against a public key given as
// the big-endian X||Y concatenation (coordSize bytes each) using the specified
// curve and hash. The verification math is delegated to
// github.com/go-i2p/crypto/ecdsa (CreateECVerifier), which length-checks the key,
// validates it is on the curve, parses the fixed-width r||s signature, hashes the
// message, and calls ecdsa.Verify. This package implements no cryptography itself.
func verifyECDSA(curve elliptic.Curve, hashFunc crypto.Hash, coordSize int, pubKey, message, sig []byte) (bool, error) {
	verifier, err := cryptoecdsa.CreateECVerifier(curve, hashFunc, pubKey)
	if err != nil {
		// Distinguish a malformed key (a hard error) from a merely bad signature.
		return false, fmt.Errorf("invalid ECDSA public key: %w", err)
	}
	if len(sig) != 2*coordSize {
		return false, fmt.Errorf("invalid ECDSA signature size: expected %d, got %d",
			2*coordSize, len(sig))
	}
	if err := verifier.Verify(message, sig); err != nil {
		// ErrInvalidSignature means the bytes simply don't verify; anything else
		// is an operational error worth surfacing.
		if errors.Is(err, cryptotypes.ErrInvalidSignature) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// verifyEd25519 performs standard Ed25519 (type 7) signature verification. The
// verification is delegated to github.com/go-i2p/crypto/ed25519. The (bool, error)
// contract matches the other verify helpers: a malformed public key is a hard
// error, while a signature that simply does not verify (including a wrong-size
// signature) is reported as (false, nil).
func verifyEd25519(pubKey, message, sig []byte) (bool, error) {
	pk, err := cryptoed25519.NewEd25519PublicKey(pubKey)
	if err != nil {
		return false, fmt.Errorf("invalid Ed25519 public key size: expected %d, got %d",
			ed25519.PublicKeySize, len(pubKey))
	}
	verifier, err := pk.NewVerifier()
	if err != nil {
		return false, fmt.Errorf("failed to create Ed25519 verifier: %w", err)
	}
	if err := verifier.Verify(message, sig); err != nil {
		return false, nil
	}
	return true, nil
}

// verifyRedDSA verifies a Red25519 (type 11) signature using the spec's VERIFY
// rule (red25519.md §RedDSA functions): HStar-domain-separated challenge with
// the cofactor equation. The cryptographic rule lives in
// github.com/go-i2p/crypto/red25519; this only adapts the result.
func verifyRedDSA(pubKey, message, sig []byte) (bool, error) {
	pk, err := red25519.NewRed25519PublicKey(pubKey)
	if err != nil {
		return false, fmt.Errorf("invalid RedDSA public key: %w", err)
	}
	verifier, err := pk.NewVerifier()
	if err != nil {
		return false, fmt.Errorf("failed to create RedDSA verifier: %w", err)
	}
	if err := verifier.Verify(message, sig); err != nil {
		return false, nil
	}
	return true, nil
}

// verifyDSA verifies a DSA-SHA1 (type 0) signature.
func verifyDSA(pubKey, message, sig []byte) (bool, error) {
	pk, err := dsa.NewDSAPublicKey(pubKey)
	if err != nil {
		return false, fmt.Errorf("invalid DSA public key: %w", err)
	}
	verifier, err := pk.NewVerifier()
	if err != nil {
		return false, fmt.Errorf("failed to create DSA verifier: %w", err)
	}
	return verifier.Verify(message, sig) == nil, nil
}

// verifyEd25519ph performs prehashed Ed25519 (Ed25519ph) signature verification.
// Per RFC 8032 Section 5.1, Ed25519ph requires the message to be hashed with SHA-512
// before signing/verification. This delegates to the go-i2p/crypto/ed25519ph package
// which handles the pre-hashing and domain separation internally.
func verifyEd25519ph(pubKey, message, sig []byte) (bool, error) {
	pk, err := ed25519ph.NewEd25519phPublicKey(pubKey)
	if err != nil {
		return false, fmt.Errorf("invalid Ed25519ph public key: %w", err)
	}
	verifier, err := pk.NewVerifier()
	if err != nil {
		return false, fmt.Errorf("failed to create Ed25519ph verifier: %w", err)
	}
	err = verifier.Verify(message, sig)
	return err == nil, nil
}

// CreateOfflineSignature generates a complete OfflineSignature by signing the appropriate
// data with the destination's private key. This function implements the spec
// recommendation that offline signatures "can, and should, be generated offline."
//
// Parameters:
//   - expires: Unix timestamp (seconds since epoch) when the transient key expires
//   - transientSigType: Signature type of the transient signing public key
//   - transientPublicKey: Raw bytes of the transient signing public key
//   - signer: A crypto.Signer holding the destination's private key.
//     Ed25519 (type 7/8), RedDSA (type 11), and ECDSA-P256/P384/P521 (types 1-3)
//     are supported. For RedDSA the signer must be an ed25519.PrivateKey, which
//     is converted with the spec's CONVERT_ED25519_PRIVATE before signing. Legacy
//     types (DSA, RSA) return errors.
//   - destinationSigType: Signature type of the destination key
//
// Returns the signed OfflineSignature, or an error if parameters are invalid.
func CreateOfflineSignature(
	expires uint32,
	transientSigType uint16,
	transientPublicKey []byte,
	signer crypto.Signer,
	destinationSigType uint16,
) (OfflineSignature, error) {
	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "CreateOfflineSignature", "expires": expires, "transient_sig_type": transientSigType, "dest_sig_type": destinationSigType}).Debug("Creating offline signature with signing")
	if err := validateCreateParams(expires, transientSigType, transientPublicKey, destinationSigType); err != nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "CreateOfflineSignature"}).Error(err.Error())
		return OfflineSignature{}, err
	}
	signedData := computeSignedData(expires, transientSigType, transientPublicKey)
	sig, err := signWithDestinationType(destinationSigType, signer, signedData)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "CreateOfflineSignature"}).Error("Failed to sign offline signature")
		return OfflineSignature{}, fmt.Errorf("failed to sign: %w", err)
	}
	log.WithFields(logger.Fields{"pkg": "offline_signature", "func": "CreateOfflineSignature"}).Debug("Successfully signed offline signature")
	return NewOfflineSignature(expires, transientSigType, transientPublicKey, sig, destinationSigType)
}

// validateCreateParams validates the input parameters for CreateOfflineSignature.
func validateCreateParams(expires uint32, transientSigType uint16, transientPublicKey []byte, destSigType uint16) error {
	if expires == 0 {
		return errors.New("expires must be non-zero")
	}
	expectedKeySize := SigningPublicKeySize(transientSigType)
	if expectedKeySize == 0 {
		return fmt.Errorf("%w: transient key type %d", ErrUnknownSignatureType, transientSigType)
	}
	if len(transientPublicKey) != expectedKeySize {
		return fmt.Errorf("transient public key size mismatch: expected %d, got %d",
			expectedKeySize, len(transientPublicKey))
	}
	if SignatureSize(destSigType) == 0 {
		return fmt.Errorf("%w: destination signature type %d", ErrUnknownSignatureType, destSigType)
	}
	return nil
}

// signWithDestinationType signs the data using the appropriate algorithm for the destination type.
// Supported types: Ed25519 (7), Ed25519ph (8), RedDSA (11), ECDSA-P256/P384/P521 (1-3).
// RedDSA converts the crypto.Signer's Ed25519 key with the spec's CONVERT_ED25519_PRIVATE
// and signs with the randomized Red25519 signer in github.com/go-i2p/crypto/red25519.
// Legacy types (DSA-SHA1, RSA) return "not implemented" errors.
func signWithDestinationType(destSigType uint16, signer crypto.Signer, message []byte) ([]byte, error) {
	switch destSigType {
	case signature.SIGNATURE_TYPE_EDDSA_SHA512_ED25519:
		return ed25519Sign(signer, message)
	case signature.SIGNATURE_TYPE_REDDSA_SHA512_ED25519:
		return redDSASign(signer, message)
	case signature.SIGNATURE_TYPE_EDDSA_SHA512_ED25519PH:
		return ed25519phSign(signer, message)
	case signature.SIGNATURE_TYPE_ECDSA_SHA256_P256:
		return ecdsaSign(signer, message, crypto.SHA256, 32)
	case signature.SIGNATURE_TYPE_ECDSA_SHA384_P384:
		return ecdsaSign(signer, message, crypto.SHA384, 48)
	case signature.SIGNATURE_TYPE_ECDSA_SHA512_P521:
		return ecdsaSign(signer, message, crypto.SHA512, 66)
	case signature.SIGNATURE_TYPE_DSA_SHA1,
		signature.SIGNATURE_TYPE_RSA_SHA256_2048,
		signature.SIGNATURE_TYPE_RSA_SHA384_3072,
		signature.SIGNATURE_TYPE_RSA_SHA512_4096:
		return nil, fmt.Errorf("signing not implemented for legacy destination type %d", destSigType)
	default:
		return nil, fmt.Errorf("signing not implemented for destination type %d", destSigType)
	}
}

// ed25519Sign signs message with an Ed25519 private key via the crypto.Signer interface.
// Ed25519 does not pre-hash; passing crypto.Hash(0) signals direct signing.
func ed25519Sign(signer crypto.Signer, message []byte) ([]byte, error) {
	sig, err := signer.Sign(nil, message, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("Ed25519 signing failed: %w", err)
	}
	return sig, nil
}

// redDSASign signs message with RedDSA (type 11) via the crypto.Signer interface.
//
// A crypto.Signer gives no access to raw key bytes for arbitrary schemes, so the
// signer must be an ed25519.PrivateKey. Its bytes are converted with the spec's
// CONVERT_ED25519_PRIVATE (red25519.md §Conversion functions) and the message is
// signed with the randomized Red25519 signer from github.com/go-i2p/crypto/red25519.
func redDSASign(signer crypto.Signer, message []byte) ([]byte, error) {
	priv, ok := signer.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("RedDSA signing requires an ed25519.PrivateKey signer, got %T", signer)
	}
	sk, err := red25519.ConvertEd25519PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("CONVERT_ED25519_PRIVATE failed: %w", err)
	}
	redSK, err := red25519.NewRed25519PrivateKey(sk)
	if err != nil {
		return nil, fmt.Errorf("invalid RedDSA signing key: %w", err)
	}
	rs, err := redSK.NewSigner()
	if err != nil {
		return nil, fmt.Errorf("failed to create RedDSA signer: %w", err)
	}
	sig, err := rs.Sign(message)
	if err != nil {
		return nil, fmt.Errorf("RedDSA signing failed: %w", err)
	}
	return sig, nil
}

// ed25519phSign signs message with Ed25519ph (pre-hashed) using the ed25519ph package.
// The signer must be an ed25519.PrivateKey; other key types return an error.
func ed25519phSign(signer crypto.Signer, message []byte) ([]byte, error) {
	privKey, ok := signer.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("Ed25519ph signing requires an ed25519.PrivateKey signer")
	}
	pk, err := ed25519ph.NewEd25519phPrivateKey([]byte(privKey))
	if err != nil {
		return nil, fmt.Errorf("invalid Ed25519ph private key: %w", err)
	}
	phSigner, err := pk.NewSigner()
	if err != nil {
		return nil, fmt.Errorf("failed to create Ed25519ph signer: %w", err)
	}
	return phSigner.Sign(message)
}

// ecdsaSignature is an ASN.1 structure used to decode DER-encoded ECDSA signatures
// returned by crypto.Signer implementations.
type ecdsaSignature struct {
	R, S *big.Int
}

// ecdsaSign hashes message with hashFunc, signs the digest via signer, then converts
// the DER-encoded (r,s) output to the fixed-width raw r||s format used by I2P.
func ecdsaSign(signer crypto.Signer, message []byte, hashFunc crypto.Hash, coordSize int) ([]byte, error) {
	h := hashFunc.New()
	h.Write(message)
	digest := h.Sum(nil)
	derSig, err := signer.Sign(cryptorand.Reader, digest, hashFunc)
	if err != nil {
		return nil, fmt.Errorf("ECDSA signing failed: %w", err)
	}
	return derToRawECDSA(derSig, coordSize)
}

// derToRawECDSA converts a DER-encoded ECDSA (r,s) pair to the fixed-width raw
// big-endian r||s format used by I2P.  Each value is zero-padded to coordSize bytes.
func derToRawECDSA(der []byte, coordSize int) ([]byte, error) {
	var sig ecdsaSignature
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, fmt.Errorf("failed to parse DER ECDSA signature: %w", err)
	}
	rBytes := sig.R.Bytes()
	sBytes := sig.S.Bytes()
	if len(rBytes) > coordSize || len(sBytes) > coordSize {
		return nil, fmt.Errorf("ECDSA signature coordinate exceeds expected size %d", coordSize)
	}
	raw := make([]byte, 2*coordSize)
	copy(raw[coordSize-len(rBytes):coordSize], rBytes)
	copy(raw[2*coordSize-len(sBytes):], sBytes)
	return raw, nil
}
