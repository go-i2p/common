package router_info

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-i2p/crypto/ed25519"

	"github.com/go-i2p/common/certificate"
	"github.com/go-i2p/common/data"
	"github.com/go-i2p/common/router_address"
	"github.com/go-i2p/common/router_identity"
	"github.com/go-i2p/common/signature"
	"github.com/go-i2p/crypto/types"
	"github.com/samber/oops"

	"github.com/go-i2p/logger"
)

/*
[RouterInfo]
Accurate for version 0.9.71

Description
Defines all of the data that a router wants to public for the network to see. The
RouterInfo is one of two structures stored in the network database (the other being
LeaseSet), and is keyed under the SHA256 of the contained RouterIdentity.

Contents
RouterIdentity followed by the Date, when the entry was published

+----+----+----+----+----+----+----+----+
| router_ident                          |
+                                       +
|                                       |
~                                       ~
~                                       ~
|                                       |
+----+----+----+----+----+----+----+----+
| published                             |
+----+----+----+----+----+----+----+----+
|size| RouterAddress 0                  |
+----+                                  +
|                                       |
~                                       ~
~                                       ~
|                                       |
+----+----+----+----+----+----+----+----+
| RouterAddress 1                       |
+                                       +
|                                       |
~                                       ~
~                                       ~
|                                       |
+----+----+----+----+----+----+----+----+
| RouterAddress ($size-1)               |
+                                       +
|                                       |
~                                       ~
~                                       ~
|                                       |
+----+----+----+----+-//-+----+----+----+
|psiz| options                          |
+----+----+----+----+-//-+----+----+----+
| signature                             |
+                                       +
|                                       |
+                                       +
|                                       |
+                                       +
|                                       |
+                                       +
|                                       |
+----+----+----+----+----+----+----+----+

router_ident :: RouterIdentity
                length -> >= 387 bytes

published :: Date
             length -> 8 bytes

size :: Integer
        length -> 1 byte
        The number of RouterAddresses to follow, 0-255

addresses :: [RouterAddress]
             length -> varies

peer_size :: Integer
             length -> 1 byte
             The number of peer Hashes to follow, 0-255, unused, always zero
             value -> 0

options :: data.Mapping

signature :: Signature
             length -> 40 bytes or as specified in router_ident's key certificate
*/

// RouterInfo is the represenation of an I2P RouterInfo.
//
// https://geti2p.net/spec/common-structures#routerinfo
type RouterInfo struct {
	router_identity *router_identity.RouterIdentity
	published       *data.Date
	size            *data.Integer
	addresses       []*router_address.RouterAddress
	peer_size       *data.Integer
	peer_hashes     []byte // raw peer-hash bytes (peer_size * 32) carried verbatim
	options         *data.Mapping
	signature       *signature.Signature
	// Received signed payload: the exact bytes that preceded the signature on
	// the wire, captured at parse time. Verification prefers these over
	// re-serialization because Mapping serialization canonicalizes (re-sorts)
	// keys; re-serializing an inbound record whose options mapping arrived
	// unsorted would hash different bytes than the peer signed and produce a
	// false verification failure.
	receivedSignedPayload []byte

	signedPayloadCache []byte // exact bytes over which signature was computed

	identHash *data.Hash // hash of router_identity, set at parse time
}

// NewRouterInfo creates a new RouterInfo with the specified parameters.
func NewRouterInfo(
	routerIdentity *router_identity.RouterIdentity,
	publishedTime time.Time,
	addresses []*router_address.RouterAddress,
	options map[string]string,
	signingPrivateKey types.SigningPrivateKey,
	sigType int,
) (*RouterInfo, error) {
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "NewRouterInfo"}).Debug("Creating new RouterInfo")

	publishedDate, err := createPublishedDate(publishedTime)
	if err != nil {
		return nil, err
	}

	sizeInt, peerSizeInt, err := createSizeIntegers(addresses)
	if err != nil {
		return nil, err
	}

	mapping, err := convertOptionsToMapping(options)
	if err != nil {
		return nil, err
	}

	routerInfo := assembleRouterInfoWithoutSignature(routerIdentity, publishedDate, sizeInt, addresses, peerSizeInt, mapping)

	signer, err := createSignerFromPrivateKey(signingPrivateKey, sigType)
	if err != nil {
		return nil, err
	}

	signature, err := signRouterInfoData(routerInfo, signer, sigType)
	if err != nil {
		return nil, err
	}

	routerInfo.signature = signature

	// Pre-compute a safe identity representation before entering the logger mutex.
	// Passing routerIdentity directly deadlocks: RouterIdentity.String() calls
	// KeysAndCert.Bytes() which calls log.WithFields(), re-acquiring the
	// non-reentrant sync.Mutex that logrus holds during Format().
	identHashStr := "<error>"
	if h, err := routerIdentity.Hash(); err == nil {
		identHashStr = fmt.Sprintf("%x", h[:8])
	}
	log.WithFields(logger.Fields{
		"pkg":                  "router_info",
		"func":                 "NewRouterInfo",
		"router_identity_hash": identHashStr,
		"published":            publishedDate,
		"address_count":        len(addresses),
		"options":              options,
		"signature_length":     signature.Len(),
	}).Debug("Successfully created RouterInfo")

	return routerInfo, nil
}

// createPublishedDate converts a time.Time to an I2P Date structure.
// Uses UnixMilli() instead of UnixNano() to avoid overflow for far-future timestamps
// (UnixNano is undefined outside the range ~[1678, 2262]).
func createPublishedDate(publishedTime time.Time) (*data.Date, error) {
	millis := publishedTime.UnixMilli()
	if millis < 0 {
		return nil, oops.Errorf("published date is before Unix epoch: %v", publishedTime)
	}
	dateBytes := make([]byte, data.DATE_SIZE)
	binary.BigEndian.PutUint64(dateBytes, uint64(millis))
	publishedDate, _, err := data.ReadDate(dateBytes)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "createPublishedDate"}).WithError(err).Error("Failed to create Published Date")
		return nil, oops.Wrapf(err, "failed to create published date")
	}
	return &publishedDate, nil
}

// createSizeIntegers creates the size and peer size integer fields for RouterInfo.
func createSizeIntegers(addresses []*router_address.RouterAddress) (*data.Integer, *data.Integer, error) {
	sizeInt, err := data.NewIntegerFromInt(len(addresses), 1)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "createSizeIntegers"}).WithError(err).Error("Failed to create Size Integer")
		return nil, nil, oops.Wrapf(err, "failed to create size integer")
	}

	peerSizeInt, err := data.NewIntegerFromInt(0, 1)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "createSizeIntegers"}).WithError(err).Error("Failed to create PeerSize Integer")
		return nil, nil, oops.Wrapf(err, "failed to create peer size integer")
	}

	return sizeInt, peerSizeInt, nil
}

// convertOptionsToMapping converts a Go map to an I2P data.Mapping structure.
func convertOptionsToMapping(options map[string]string) (*data.Mapping, error) {
	mapping, err := data.GoMapToMapping(options)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "convertOptionsToMapping"}).WithError(err).Error("Failed to convert options map to data.Mapping")
		return nil, oops.Wrapf(err, "failed to convert options to mapping")
	}
	return mapping, nil
}

// assembleRouterInfoWithoutSignature creates a RouterInfo structure without the signature field.
func assembleRouterInfoWithoutSignature(
	routerIdentity *router_identity.RouterIdentity,
	publishedDate *data.Date,
	sizeInt *data.Integer,
	addresses []*router_address.RouterAddress,
	peerSizeInt *data.Integer,
	mapping *data.Mapping,
) *RouterInfo {
	return &RouterInfo{
		router_identity: routerIdentity,
		published:       publishedDate,
		size:            sizeInt,
		addresses:       addresses,
		peer_size:       peerSizeInt,
		options:         mapping,
		signature:       nil, // To be set after signing
	}
}

// createSignerFromPrivateKey validates the private key and creates an appropriate signer.
// Supports Ed25519 (type 7). Legacy types (DSA_SHA1, RSA) return explicit
// "legacy unsupported" errors per the deprecation in I2P 0.9.58.
func createSignerFromPrivateKey(signingPrivateKey types.SigningPrivateKey, sigType int) (types.Signer, error) {
	if signingPrivateKey == nil {
		return nil, oops.Errorf("signing private key is nil")
	}

	switch sigType {
	case signature.SIGNATURE_TYPE_DSA_SHA1:
		return nil, oops.Errorf("legacy unsupported signature type: DSA_SHA1 (type %d) is deprecated since 0.9.58", sigType)
	case signature.SIGNATURE_TYPE_RSA_SHA256_2048,
		signature.SIGNATURE_TYPE_RSA_SHA384_3072,
		signature.SIGNATURE_TYPE_RSA_SHA512_4096:
		return nil, oops.Errorf("legacy unsupported signature type: RSA (type %d) is deprecated since 0.9.58", sigType)
	case signature.SIGNATURE_TYPE_EDDSA_SHA512_ED25519:
		return createEd25519Signer(signingPrivateKey)
	default:
		return nil, oops.Errorf("unsupported signature type: %d", sigType)
	}
}

// createEd25519Signer validates and creates an Ed25519 signer from the private key.
func createEd25519Signer(signingPrivateKey types.SigningPrivateKey) (types.Signer, error) {
	ed25519Key, ok := signingPrivateKey.(*ed25519.Ed25519PrivateKey)
	if !ok {
		return nil, oops.Errorf("expected *Ed25519PrivateKey but got %T", signingPrivateKey)
	}
	if len(*ed25519Key) != ED25519_PRIVATE_KEY_SIZE {
		return nil, oops.Errorf("invalid Ed25519 private key size: got %d, want %d", len(*ed25519Key), ED25519_PRIVATE_KEY_SIZE)
	}
	signer, err := ed25519Key.NewSigner()
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "createEd25519Signer"}).WithError(err).Error("Failed to create Ed25519 signer")
		return nil, oops.Wrapf(err, "failed to create signer")
	}
	return signer, nil
}

// signRouterInfoData serializes RouterInfo data and creates a signature.
func signRouterInfoData(routerInfo *RouterInfo, signer types.Signer, sigType int) (*signature.Signature, error) {
	dataBytes, err := routerInfo.serializeWithoutSignature()
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "signRouterInfoData"}).WithError(err).Error("Failed to serialize RouterInfo for signing")
		return nil, oops.Wrapf(err, "failed to serialize data")
	}

	signatureBytes, err := signer.Sign(dataBytes)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "signRouterInfoData"}).WithError(err).Error("Failed to sign RouterInfo data")
		return nil, oops.Wrapf(err, "failed to sign data")
	}

	sig, _, err := signature.ReadSignature(signatureBytes, sigType)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "signRouterInfoData"}).WithError(err).Error("Failed to create Signature from signature bytes")
		return nil, oops.Wrapf(err, "failed to create signature")
	}

	// Cache the exact serialized bytes over which the signature was computed,
	// so that Bytes() returns identical content without re-serializing.
	routerInfo.signedPayloadCache = make([]byte, len(dataBytes))
	copy(routerInfo.signedPayloadCache, dataBytes)

	return &sig, nil
}

// Bytes returns the RouterInfo as a []byte suitable for writing to a stream.
// Returns an error if any required field is nil.
func (router_info RouterInfo) Bytes() ([]byte, error) {
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.Bytes"}).Debug("Converting RouterInfo to bytes")
	if err := validateBytesPrerequisites(&router_info); err != nil {
		return nil, err
	}
	// If we have a cached payload from signing, return exactly those bytes
	// concatenated with the signature to guarantee sign/serialize agreement.
	if router_info.signedPayloadCache != nil && router_info.signature != nil {
		sigBytes := router_info.signature.Bytes()
		result := make([]byte, len(router_info.signedPayloadCache)+len(sigBytes))
		copy(result, router_info.signedPayloadCache)
		copy(result[len(router_info.signedPayloadCache):], sigBytes)
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.Bytes", "bytes_length": len(result)}).Debug("Converted RouterInfo to bytes (cached)")
		return result, nil
	}
	bytes, err := serializeRouterInfoFields(&router_info)
	if err != nil {
		return nil, err
	}
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.Bytes", "bytes_length": len(bytes)}).Debug("Converted RouterInfo to bytes")
	return bytes, nil
}

// validateBytesPrerequisites checks that all required RouterInfo fields are non-nil
// before serialization.
func validateBytesPrerequisites(ri *RouterInfo) error {
	if field := findNilRequiredField(ri); field != "" {
		return oops.Errorf("cannot serialize RouterInfo: %s is nil", field)
	}
	return nil
}

// findNilRequiredField checks for nil required fields and returns the first nil field name.
// Returns an empty string if all required fields are set.
func findNilRequiredField(ri *RouterInfo) string {
	switch {
	case ri.router_identity == nil:
		return "router_identity"
	case ri.published == nil:
		return "published"
	case ri.size == nil:
		return "size"
	case ri.peer_size == nil:
		return "peer_size"
	case ri.options == nil:
		return "options"
	case ri.signature == nil:
		return "signature"
	default:
		return ""
	}
}

// serializeRouterInfoFields serializes all RouterInfo fields into a byte slice,
// delegating to serializeWithoutSignature for the common prefix and appending
// the signature at the end.
func serializeRouterInfoFields(ri *RouterInfo) ([]byte, error) {
	bytes, err := ri.serializeWithoutSignature()
	if err != nil {
		return nil, err
	}
	bytes = append(bytes, ri.signature.Bytes()...)
	return bytes, nil
}

// String returns a string representation of the RouterInfo.
// Uses a value receiver (like Bytes, Options, Signature, and Network) for
// compatibility with fmt.Stringer and to allow calling on both values and pointers.
// Returns a placeholder string if any required field is nil.
func (router_info RouterInfo) String() string {
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.String"}).Debug("Converting RouterInfo to string")
	if router_info.router_identity == nil || router_info.published == nil ||
		router_info.size == nil || router_info.peer_size == nil ||
		router_info.options == nil || router_info.signature == nil {
		return "RouterInfo{<uninitialized>}"
	}
	identityBytes, err := router_info.router_identity.Bytes()
	if err != nil {
		return "RouterInfo{<error serializing identity>}"
	}
	str := "RouterIdentity: " + bytesToString(identityBytes) + "\n"
	str += "Published: " + bytesToString(router_info.published.Bytes()) + "\n"
	str += "Addresses:" + bytesToString(router_info.size.Bytes()) + "\n"
	for index, addr := range router_info.addresses {
		str += "Address " + strconv.Itoa(index) + ": " + addr.String() + "\n"
	}
	str += "Peer Size: " + bytesToString(router_info.peer_size.Bytes()) + "\n"
	optionsBytes, err := router_info.options.DataSafe()
	if err != nil {
		str += "Options: <error: " + err.Error() + ">\n"
	} else {
		str += "Options: " + bytesToString(optionsBytes) + "\n"
	}
	str += "Signature: " + bytesToString(router_info.signature.Bytes()) + "\n"
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.String", "string_length": len(str)}).Debug("Converted RouterInfo to string")
	return str
}

// RouterIdentity returns the router identity as *RouterIdentity.
func (router_info *RouterInfo) RouterIdentity() *router_identity.RouterIdentity {
	return router_info.router_identity
}

// IdentHash returns the identity hash (sha256 sum) for this RouterInfo.
func (router_info *RouterInfo) IdentHash() (data.Hash, error) {
	if router_info.identHash != nil {
		return *router_info.identHash, nil
	}

	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.IdentHash"}).Debug("Calculating IdentHash for RouterInfo")

	// Check if router_identity is nil (e.g., uninitialized RouterInfo in tests)
	if router_info.router_identity == nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.IdentHash"}).Debug("RouterInfo has nil router_identity, cannot calculate IdentHash")
		return data.Hash{}, fmt.Errorf("router_identity is nil")
	}

	// Hash the complete RouterIdentity bytes as per I2P specification
	identityData, err := router_info.router_identity.Bytes()
	if err != nil {
		return data.Hash{}, err
	}
	hash := data.HashData(identityData)
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.IdentHash", "hash": hash}).Debug("Calculated IdentHash for RouterInfo")
	return hash, nil
}

// Published returns the date this RouterInfo was published as an I2P Date.
func (router_info *RouterInfo) Published() *data.Date {
	return router_info.published
}

// RouterAddressCount returns the count of RouterAddress in this RouterInfo as a Go integer.
// Returns 0 if the size field is nil (e.g., uninitialized or failed-parse RouterInfo).
func (router_info *RouterInfo) RouterAddressCount() int {
	if router_info.size == nil {
		return 0
	}
	count := router_info.size.Int()
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.RouterAddressCount", "count": count}).Debug("Retrieved RouterAddressCount from RouterInfo")
	return count
}

// RouterAddresses returns all RouterAddresses for this RouterInfo as []*router_address.RouterAddress.
func (router_info *RouterInfo) RouterAddresses() []*router_address.RouterAddress {
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.RouterAddresses", "address_count": len(router_info.addresses)}).Debug("Retrieved RouterAddresses from RouterInfo")
	return router_info.addresses
}

// PeerSize returns the peer size as a Go integer.
// Returns 0 if the peer_size field is nil (e.g., uninitialized or failed-parse RouterInfo).
func (router_info *RouterInfo) PeerSize() int {
	// Peer size is unused according to I2P spec (always 0):
	// https://geti2p.net/spec/common-structures#routerinfo
	// But we return the actual field value to maintain API contract
	if router_info.peer_size == nil {
		return 0
	}
	return router_info.peer_size.Int()
}

// Options returns the options for this RouterInfo as an I2P data.Mapping.
// Returns an empty Mapping if the options field is nil.
func (router_info RouterInfo) Options() (mapping data.Mapping) {
	if router_info.options == nil {
		return data.Mapping{}
	}
	return *router_info.options
}

// Signature returns the signature for this RouterInfo as an I2P Signature.
// Returns a zero-value Signature if the signature field is nil.
func (router_info RouterInfo) Signature() (sig signature.Signature) {
	if router_info.signature == nil {
		return signature.Signature{}
	}
	return *router_info.signature
}

// Network implements net.Addr
func (router_info RouterInfo) Network() string {
	return I2P_NETWORK_NAME
}

// AddAddress adds a RouterAddress to this RouterInfo and updates the size field.
// Returns an error if address is nil, if the address is not publishable, or if
// the address count would exceed 255 (max for 1-byte Integer).
func (router_info *RouterInfo) AddAddress(address *router_address.RouterAddress) error {
	if address == nil {
		return oops.Errorf("cannot add nil address")
	}
	if err := address.ValidatePublishable(); err != nil {
		return oops.Wrapf(err, "refusing to add unpublishable address")
	}
	newCount := len(router_info.addresses) + 1
	newSize, err := data.NewIntegerFromInt(newCount, 1)
	if err != nil {
		return oops.Wrapf(err, "cannot add address: count %d exceeds 1-byte integer max", newCount)
	}
	router_info.addresses = append(router_info.addresses, address)
	router_info.size = newSize
	// Invalidate the existing signature and cached payload since the data has changed.
	// Callers must re-sign the RouterInfo after adding addresses.
	router_info.signature = nil
	router_info.signedPayloadCache = nil
	return nil
}

// ReSign updates the published timestamp and re-computes the RouterInfo signature
// using the provided private key and signature type. Call this after AddAddress
// (or any other mutation that invalidates the signature).
//
// sigType must be signature.SIGNATURE_TYPE_EDDSA_SHA512_ED25519 (7).
// signingPrivateKey must be a *ed25519.Ed25519PrivateKey.
func (router_info *RouterInfo) ReSign(publishedTime time.Time, signingPrivateKey types.SigningPrivateKey, sigType int) error {
	publishedDate, err := createPublishedDate(publishedTime)
	if err != nil {
		return err
	}

	sizeInt, peerSizeInt, err := createSizeIntegers(router_info.addresses)
	if err != nil {
		return err
	}

	router_info.published = publishedDate
	router_info.size = sizeInt
	router_info.peer_size = peerSizeInt
	// ReSign produces a new outbound RouterInfo; peer_size is reset to zero per
	// spec ("unused, always zero"), so any peer hash bytes from a prior parse
	// must be dropped to keep peer_size and the hash list consistent.
	router_info.peer_hashes = nil
	// The bytes captured at parse time no longer describe this record: drop
	// them so verification of the freshly signed data uses a real
	// serialization (and in-memory tampering stays detectable).
	router_info.receivedSignedPayload = nil

	signer, err := createSignerFromPrivateKey(signingPrivateKey, sigType)
	if err != nil {
		return err
	}

	sig, err := signRouterInfoData(router_info, signer, sigType)
	if err != nil {
		return err
	}

	router_info.signature = sig
	log.WithFields(logger.Fields{
		"pkg":              "router_info",
		"func":             "RouterInfo.ReSign",
		"address_count":    len(router_info.addresses),
		"signature_length": sig.Len(),
	}).Debug("RouterInfo re-signed successfully")
	return nil
}

// getOptionString retrieves a string value from the RouterInfo options mapping,
// reducing duplication between RouterCapabilities and RouterVersion.
func (router_info *RouterInfo) getOptionString(optionKey, fieldLabel string) string {
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.getOptionString"}).Debug("Retrieving " + fieldLabel)
	if router_info.options == nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.getOptionString"}).Debug(fieldLabel + " called with nil options, returning empty string")
		return ""
	}
	str, err := data.ToI2PString(optionKey)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.getOptionString"}).WithError(err).Error("Failed to create I2PString for '" + optionKey + "'")
		return ""
	}
	val := string(router_info.options.Values().Get(str))
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.getOptionString", fieldLabel: val}).Debug("Retrieved " + fieldLabel)
	return val
}

// RouterCapabilities returns the capabilities string for this RouterInfo.
// Returns an empty string if the options field is nil (e.g. zero-value or failed-parse RouterInfo).
func (router_info *RouterInfo) RouterCapabilities() string {
	return router_info.getOptionString("caps", "capabilities")
}

// RouterVersion returns the version string for this RouterInfo.
// Returns an empty string if the options field is nil (e.g. zero-value or failed-parse RouterInfo).
func (router_info *RouterInfo) RouterVersion() string {
	return router_info.getOptionString("router.version", "version")
}

// GoodVersion checks if the RouterInfo version is acceptable.
func (router_info *RouterInfo) GoodVersion() (bool, error) {
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.GoodVersion"}).Debug("Checking if RouterVersion is good")
	version := router_info.RouterVersion()

	versionParts, err := parseAndValidateVersionString(version)
	if err != nil {
		return false, err
	}

	majorVersion, err := validateMajorVersion(versionParts[0], version)
	if err != nil {
		return false, err
	}

	minorVersion, err := validateMinorVersion(versionParts[1], majorVersion, version)
	if err != nil {
		return false, err
	}

	isValid, err := validatePatchVersionRange(versionParts[2], minorVersion, version)
	if err != nil {
		return false, err
	}

	if isValid {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.GoodVersion", "version": version}).Debug("Version is in good range")
		return true, nil
	}

	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.GoodVersion", "version": version}).Warn("Version not in good range")
	return false, oops.Errorf("version not in good range: %s", version)
}

// parseAndValidateVersionString splits version string and validates format.
func parseAndValidateVersionString(version string) ([]string, error) {
	v := strings.Split(version, ".")
	if len(v) != 3 {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "parseAndValidateVersionString", "version": version}).Warn("Invalid version format", v)
		return nil, oops.Errorf("invalid version format: %s", version)
	}

	v[0] = cleanString(v[0])
	v[1] = cleanString(v[1])
	v[2] = cleanString(v[2])
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "parseAndValidateVersionString", "version": version}).Debugf("Checking version: '%s''%s''%s'", v[0], v[1], v[2])

	return v, nil
}

// validateMajorVersion parses and validates the major version component.
func validateMajorVersion(majorStr, version string) (int, error) {
	pos0, err := strconv.Atoi(majorStr)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "validateMajorVersion"}).WithError(err).Error("Failed to parse version component 0")
		return 0, oops.Errorf("Failed to parse version component 0: '%s' '%s'", majorStr, err)
	}

	if pos0 != 0 {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "validateMajorVersion", "version": version}).Debug("Invalid version at position 0:", majorStr)
		return 0, oops.Errorf("Invalid version at position 0: %s", majorStr)
	}

	return pos0, nil
}

// validateMinorVersion parses and validates the minor version component.
func validateMinorVersion(minorStr string, majorVersion int, version string) (int, error) {
	if majorVersion != 0 {
		return 0, oops.Errorf("Invalid major version: %d", majorVersion)
	}

	pos1, err := strconv.Atoi(minorStr)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "validateMinorVersion"}).WithError(err).Error("Failed to parse version component 1")
		return 0, oops.Errorf("Failed to parse version component 1: '%s'", minorStr)
	}

	if pos1 != 9 {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "validateMinorVersion", "version": version}).Debug("Invalid version at position 1:", minorStr)
		return 0, oops.Errorf("Invalid version at position 1: %s", minorStr)
	}

	return pos1, nil
}

// validatePatchVersionRange parses and validates the patch version is within acceptable range.
func validatePatchVersionRange(patchStr string, minorVersion int, version string) (bool, error) {
	if minorVersion != 9 {
		return false, oops.Errorf("Invalid minor version: %d", minorVersion)
	}

	val, err := strconv.Atoi(patchStr)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "validatePatchVersionRange"}).WithError(err).Error("Failed to parse version component 2")
		return false, oops.Errorf("Failed to parse version component 2: '%s'", patchStr)
	}

	return val >= MIN_GOOD_VERSION && val <= MAX_GOOD_VERSION, nil
}

// UnCongested checks if the RouterInfo indicates the router is not congested.
// Per the I2P spec, congestion indicators are:
//   - D: medium congestion
//   - E: high congestion
//   - G: rejecting tunnels
//
// Note: K is a bandwidth class ("Under 12 KBps"), NOT a congestion indicator.
func (router_info *RouterInfo) UnCongested() bool {
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.UnCongested"}).Debug("Checking if RouterInfo is uncongested")
	caps := router_info.RouterCapabilities()
	if strings.Contains(caps, "D") {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.UnCongested", "reason": "D capability (medium congestion)"}).Warn("RouterInfo is congested")
		return false
	}
	if strings.Contains(caps, "E") {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.UnCongested", "reason": "E capability (high congestion)"}).Warn("RouterInfo is congested")
		return false
	}
	if strings.Contains(caps, "G") {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.UnCongested", "reason": "G capability (rejecting tunnels)"}).Warn("RouterInfo is congested")
		return false
	}
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.UnCongested"}).Debug("RouterInfo is uncongested")
	return true
}

// Reachable checks if the RouterInfo indicates the router is reachable.
func (router_info *RouterInfo) Reachable() bool {
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.Reachable"}).Debug("Checking if RouterInfo is reachable")
	caps := router_info.RouterCapabilities()
	if strings.Contains(caps, "U") {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "RouterInfo.Reachable", "reason": "U capability"}).Debug("RouterInfo is unreachable")
		return false
	}
	// return strings.Contains(caps, "R")
	reachable := strings.Contains(caps, "R")
	log.WithFields(logger.Fields{
		"pkg":       "router_info",
		"func":      "RouterInfo.Reachable",
		"reachable": reachable,
		"reason":    "R capability",
	}).Debug("Checked RouterInfo reachability")
	return reachable
}

// serializeWithoutSignature serializes the RouterInfo up to (but not including) the signature.
func (ri *RouterInfo) serializeWithoutSignature() ([]byte, error) {
	var bytes []byte
	// Serialize RouterIdentity
	identityBytes, err := ri.router_identity.Bytes()
	if err != nil {
		return nil, err
	}
	bytes = append(bytes, identityBytes...)

	// Serialize Published Date
	bytes = append(bytes, ri.published.Bytes()...)

	// Serialize Size
	bytes = append(bytes, ri.size.Bytes()...)

	// Serialize Addresses.
	// Use Serialize (not Bytes) so that an address that fails to serialize is
	// reported instead of contributing zero bytes while still being counted by
	// size — which would silently truncate the payload and mis-sign it.
	for _, addr := range ri.addresses {
		addrBytes, addrErr := addr.Serialize()
		if addrErr != nil {
			return nil, oops.Wrapf(addrErr, "failed to serialize router address")
		}
		bytes = append(bytes, addrBytes...)
	}

	// Serialize PeerSize and any peer Hash data that follows it.
	// Per spec the field is "unused, always zero", but when a peer_size > 0 is
	// present the peer_size * 32 router Hash bytes are part of the signed
	// payload and must be re-emitted verbatim for the signature to verify.
	bytes = append(bytes, ri.peer_size.Bytes()...)
	if len(ri.peer_hashes) > 0 {
		bytes = append(bytes, ri.peer_hashes...)
	}

	// Serialize Options
	optionsData, err := ri.options.DataSafe()
	if err != nil {
		return nil, oops.Wrapf(err, "failed to serialize router info options mapping")
	}
	bytes = append(bytes, optionsData...)

	return bytes, nil
}

// ReadRouterInfo returns RouterInfo from a []byte.
// The remaining bytes after the specified length are also returned.
// Returns an error if parsing failed.
func ReadRouterInfo(bytes []byte) (info RouterInfo, remainder []byte, err error) {
	log.WithFields(logger.Fields{"pkg": "router_info", "func": "ReadRouterInfo", "input_length": len(bytes)}).Debug("Reading RouterInfo from bytes")

	if err = validateRouterInfoMinSize(bytes); err != nil {
		return info, remainder, err
	}

	info, remainder, err = parseRouterInfoCore(bytes)
	if err != nil {
		return info, remainder, err
	}

	info.addresses, remainder, err = parseRouterAddresses(info.size, remainder)
	if err != nil {
		return info, remainder, err
	}

	info.peer_size, info.peer_hashes, info.options, remainder, err = parsePeerSizeAndOptions(remainder)
	if err != nil {
		return info, remainder, err
	}

	// Capture the exact bytes that preceded the signature as they arrived on
	// the wire. Verification of a parsed record must use the received encoding:
	// Mapping serialization canonicalizes (re-sorts) keys, so re-serializing an
	// inbound record whose options mapping arrived unsorted would hash different
	// bytes than the peer signed and produce a false verification failure.
	// Locally-signed records keep this nil and are verified against
	// re-serialization, so in-memory tampering remains detectable.
	info.receivedSignedPayload = make([]byte, len(bytes)-len(remainder))
	copy(info.receivedSignedPayload, bytes[:len(bytes)-len(remainder)])

	info.signature, remainder, err = parseRouterInfoSignature(info.router_identity, remainder)
	if err != nil {
		return info, remainder, err
	}

	logReadRouterInfoSuccess(info, remainder)
	return info, remainder, err
}

// validateRouterInfoMinSize checks that data meets minimum size requirements for RouterInfo.
func validateRouterInfoMinSize(bytes []byte) error {
	if len(bytes) < ROUTER_INFO_MIN_SIZE {
		log.WithFields(logger.Fields{
			"pkg":          "router_info",
			"func":         "validateRouterInfoMinSize",
			"at":           "ReadRouterInfo",
			"data_len":     len(bytes),
			"required_len": ROUTER_INFO_MIN_SIZE,
			"reason":       "data too short",
		}).Error("error parsing router info")
		return oops.Errorf("data too short for RouterInfo: need at least %d bytes, got %d", ROUTER_INFO_MIN_SIZE, len(bytes))
	}
	return nil
}

// logReadRouterInfoSuccess logs successful parsing of RouterInfo.
func logReadRouterInfoSuccess(info RouterInfo, remainder []byte) {
	// Pre-compute a safe identity representation before entering the logger mutex.
	// Passing info.router_identity directly deadlocks: RouterIdentity.String() calls
	// KeysAndCert.Bytes() which re-acquires the non-reentrant logrus mutex.
	identHashStr := "<nil>"
	if info.router_identity != nil {
		if h, err := info.router_identity.Hash(); err == nil {
			identHashStr = fmt.Sprintf("%x", h[:8])
		} else {
			identHashStr = "<error>"
		}
	}
	log.WithFields(logger.Fields{
		"pkg":                  "router_info",
		"func":                 "logReadRouterInfoSuccess",
		"router_identity_hash": identHashStr,
		"published":            info.published,
		"address_count":        len(info.addresses),
		"remainder_length":     len(remainder),
	}).Debug("Successfully read RouterInfo")
}

// parseRouterInfoCore reads the RouterIdentity, published date, and address count from bytes.
func parseRouterInfoCore(bytes []byte) (info RouterInfo, remainder []byte, err error) {
	info.router_identity, remainder, err = router_identity.ReadRouterIdentity(bytes)
	if err != nil {
		log.WithFields(logger.Fields{
			"pkg":          "router_info",
			"func":         "parseRouterInfoCore",
			"at":           "(RouterInfo) parseRouterInfoCore",
			"data_len":     len(bytes),
			"required_len": ROUTER_INFO_MIN_SIZE,
			"reason":       "not enough data",
		}).Error("error parsing router info")
		return info, remainder, err
	}
	if hash, hashErr := info.router_identity.Hash(); hashErr == nil {
		info.identHash = (*data.Hash)(&hash)
	}

	info.published, remainder, err = data.NewDate(remainder)
	if err != nil {
		log.WithFields(logger.Fields{
			"pkg":          "router_info",
			"func":         "parseRouterInfoCore",
			"at":           "(RouterInfo) parseRouterInfoCore",
			"data_len":     len(remainder),
			"required_len": data.DATE_SIZE,
			"reason":       "not enough data",
		}).Error("error parsing router info")
		return info, remainder, err
	}

	info.size, remainder, err = data.NewInteger(remainder, 1)
	if err != nil {
		log.WithFields(logger.Fields{
			"pkg":          "router_info",
			"func":         "parseRouterInfoCore",
			"at":           "(RouterInfo) parseRouterInfoCore",
			"data_len":     len(remainder),
			"required_len": 1,
			"reason":       "read error",
		}).Error("error parsing router info size")
		return info, remainder, err
	}

	return info, remainder, err
}

// parseRouterAddresses reads the specified number of RouterAddress structures from bytes.
func parseRouterAddresses(size *data.Integer, remainder []byte) ([]*router_address.RouterAddress, []byte, error) {
	var addresses []*router_address.RouterAddress

	for i := 0; i < size.Int(); i++ {
		address, more, err := router_address.ReadRouterAddress(remainder)
		remainder = more
		if err != nil {
			log.WithFields(logger.Fields{
				"pkg":      "router_info",
				"func":     "parseRouterAddresses",
				"at":       "(RouterInfo) parseRouterAddresses",
				"data_len": len(remainder),
				"reason":   "not enough data",
			}).Error("error parsing router address")
			return addresses, remainder, err
		}
		addresses = append(addresses, &address)
	}

	return addresses, remainder, nil
}

// parsePeerSizeAndOptions reads the peer size, any peer hash data, and the
// options mapping from bytes. The peer hashes are returned so that a parsed
// RouterInfo can be re-serialized byte-for-byte (the structure is signed, so
// dropping bytes here would break signature verification on re-publish).
func parsePeerSizeAndOptions(remainder []byte) (*data.Integer, []byte, *data.Mapping, []byte, error) {
	peer_size, peer_hashes, remainder, err := parsePeerSizeFromBytes(remainder)
	if err != nil {
		return nil, nil, nil, remainder, err
	}

	options, remainder, err := parseOptionsMapping(remainder)
	if err != nil {
		return peer_size, peer_hashes, options, remainder, err
	}

	return peer_size, peer_hashes, options, remainder, nil
}

// parsePeerSizeFromBytes extracts the peer size integer and the peer_size * 32
// bytes of router hashes that may follow it.
//
// Per the I2P spec, peer_size is "unused, always zero", but the wire format
// permits "a list of that many router hashes". Those bytes are retained rather
// than discarded: RouterInfo is a signed structure, and a parse→serialize
// round-trip must reproduce the original bytes or the signature will not
// verify.
func parsePeerSizeFromBytes(remainder []byte) (*data.Integer, []byte, []byte, error) {
	peer_size, remainder, err := data.NewInteger(remainder, 1)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "parsePeerSizeFromBytes"}).WithError(err).Error("Failed to read PeerSize")
		return nil, nil, remainder, err
	}
	if peer_size.Int() == 0 {
		return peer_size, nil, remainder, nil
	}

	hashBytes := peer_size.Int() * PEER_HASH_SIZE
	if len(remainder) < hashBytes {
		return peer_size, nil, remainder, oops.Errorf("not enough data to read %d peer hashes (%d bytes needed, %d available)", peer_size.Int(), hashBytes, len(remainder))
	}
	peer_hashes := make([]byte, hashBytes)
	copy(peer_hashes, remainder[:hashBytes])
	remainder = remainder[hashBytes:]

	log.WithFields(logger.Fields{
		"pkg":       "router_info",
		"func":      "parsePeerSizeFromBytes",
		"peer_size": peer_size.Int(),
	}).Warn("Spec deviation: peer_size is non-zero (spec: unused, always zero); retaining peer hash data for byte-exact re-serialization")

	return peer_size, peer_hashes, remainder, nil
}

// parseOptionsMapping extracts the options mapping and handles error categorization.
func parseOptionsMapping(remainder []byte) (*data.Mapping, []byte, error) {
	var errs []error
	options, remainder, errs := data.NewMapping(remainder)
	if len(errs) == 0 {
		return options, remainder, nil
	}

	if hasCriticalMappingErrors(errs) {
		logCriticalMappingErrors(remainder, errs)
		return options, remainder, errs[0]
	}

	logMappingWarnings()
	return options, remainder, nil
}

// hasCriticalMappingErrors checks if any errors are critical (not just warnings).
func hasCriticalMappingErrors(errs []error) bool {
	for _, e := range errs {
		if !strings.Contains(e.Error(), "warning parsing mapping: data exists beyond length of mapping") {
			return true
		}
	}
	return false
}

// logCriticalMappingErrors logs critical mapping parsing errors.
func logCriticalMappingErrors(remainder []byte, errs []error) {
	errMsgs := make([]string, len(errs))
	for i, e := range errs {
		errMsgs[i] = e.Error()
	}
	log.WithFields(logger.Fields{
		"pkg":      "router_info",
		"func":     "logCriticalMappingErrors",
		"at":       "(RouterInfo) parsePeerSizeAndOptions",
		"data_len": len(remainder),
		"errors":   strings.Join(errMsgs, "; "),
		"reason":   "mapping parse errors",
	}).Error("error parsing router info")
}

// logMappingWarnings logs debug info about extra data beyond mapping length.
// This is normal when a mapping is embedded inside a larger structure.
func logMappingWarnings() {
	log.WithFields(logger.Fields{
		"pkg":    "router_info",
		"func":   "logMappingWarnings",
		"at":     "(RouterInfo) parsePeerSizeAndOptions",
		"reason": "extra data beyond mapping length",
	}).Debug("mapping format violation")
}

// parseRouterInfoSignature extracts signature type from certificate and reads the signature.
// getCertificateTypeFromIdentity extracts and validates the certificate type from router identity.
// Returns the certificate type, certificate data, and any error encountered.
func getCertificateTypeFromIdentity(router_identity *router_identity.RouterIdentity) (int, []byte, error) {
	cert := router_identity.Certificate()
	kind, err := cert.Type()
	if err != nil {
		log.WithFields(logger.Fields{
			"pkg":    "router_info",
			"func":   "getCertificateTypeFromIdentity",
			"at":     "getCertificateTypeFromIdentity",
			"reason": "invalid certificate type",
		}).Error("error parsing router info signature")
		return 0, nil, oops.Wrapf(err, "invalid certificate type")
	}

	certData, err := cert.Data()
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "getCertificateTypeFromIdentity"}).WithError(err).Error("Failed to read Certificate Data")
		return 0, nil, err
	}

	log.WithFields(logger.Fields{
		"pkg":         "router_info",
		"func":        "getCertificateTypeFromIdentity",
		"at":          "getCertificateTypeFromIdentity",
		"cert_type":   kind,
		"cert_length": len(certData),
	}).Debug("Processing certificate")

	return kind, certData, nil
}

// getSignatureTypeFromCert extracts the signature type from a certificate.
// Returns the signature type and any error encountered.
func getSignatureTypeFromCert(cert *certificate.Certificate) (int, error) {
	sigType, err := certificate.GetSignatureTypeFromCertificate(*cert)
	if err != nil {
		log.WithFields(logger.Fields{"pkg": "router_info", "func": "getSignatureTypeFromCert"}).WithError(err).Error("Failed to get signature type from certificate")
		return 0, oops.Wrapf(err, "certificate signature type error")
	}
	return sigType, nil
}

// validateSignatureType validates that the signature type is a recognized I2P
// signature type. Accepts types 0-11, reserved GOST types 9-10, reserved MLDSA
// types 12-20, and experimental types 65280-65534. Returns error for completely
// unknown types. This delegates to the signature package's SignatureSize for
// authoritative type validation.
func validateSignatureType(sigType int, cert *certificate.Certificate) error {
	// Use the signature package as single source of truth for type validation
	_, err := signature.SignatureSize(sigType)
	if err != nil {
		log.WithFields(logger.Fields{
			"pkg":     "router_info",
			"func":    "validateSignatureType",
			"sigType": sigType,
		}).Error("Invalid signature type detected")
		return oops.Wrapf(err, "invalid signature type: %d", sigType)
	}
	if sigType <= signature.SIGNATURE_TYPE_RSA_SHA256_2048 {
		log.WithFields(logger.Fields{
			"pkg":     "router_info",
			"func":    "validateSignatureType",
			"sigType": sigType,
		}).Warn("Deprecated signature type (types 0-4 are deprecated as of 0.9.58)")
	}
	log.WithFields(logger.Fields{
		"pkg":     "router_info",
		"func":    "validateSignatureType",
		"sigType": sigType,
	}).Debug("Got sigType")
	return nil
}

// parseSignatureData parses the signature from data using the specified signature type.
// Returns the parsed signature, remaining data, and any error encountered.
func parseSignatureData(data []byte, sigType int) (*signature.Signature, []byte, error) {
	sig, remainder, err := signature.NewSignature(data, sigType)
	if err != nil {
		log.WithFields(logger.Fields{
			"pkg":      "router_info",
			"func":     "parseSignatureData",
			"at":       "parseSignatureData",
			"data_len": len(data),
			"reason":   "not enough data",
		}).Error("error parsing router info")
		return nil, remainder, oops.Errorf("error parsing router info: not enough data to read signature")
	}
	return sig, remainder, nil
}

func parseRouterInfoSignature(ri *router_identity.RouterIdentity, remainder []byte) (*signature.Signature, []byte, error) {
	certType, _, err := getCertificateTypeFromIdentity(ri)
	if err != nil {
		return nil, remainder, err
	}

	var sigType int
	if certType == certificate.CERT_KEY {
		cert := ri.Certificate()
		sigType, err = getSignatureTypeFromCert(cert)
		if err != nil {
			return nil, remainder, err
		}
	} else {
		// NULL certificate (type 0) and other non-KEY types default to DSA_SHA1
		sigType = signature.SIGNATURE_TYPE_DSA_SHA1
		log.WithFields(logger.Fields{
			"pkg":       "router_info",
			"func":      "parseRouterInfoSignature",
			"cert_type": certType,
			"sig_type":  sigType,
		}).Debug("Non-KEY certificate, defaulting to DSA_SHA1 signature type")
	}

	if err := validateSignatureType(sigType, ri.Certificate()); err != nil {
		return nil, remainder, err
	}

	return parseSignatureData(remainder, sigType)
}
