package restricted

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	installerNamespace = "patchdeck-installer"
	maxInstallerBytes  = 64 << 20
	maxSigningBytes    = 16 << 10
)

type Installer struct {
	Artifact  []byte
	Signature []byte
}

// LoadInstaller verifies the exact bytes that the server will offer. The public
// key path is operator-controlled and must refer to an independently trusted key.
func LoadInstaller(artifactPath, signaturePath, publicKeyPath string) (*Installer, error) {
	key, err := readArtifact(publicKeyPath, maxSigningBytes)
	if err != nil {
		return nil, fmt.Errorf("installer public key: %w", err)
	}
	publicKey, _, options, rest, err := ssh.ParseAuthorizedKey(key)
	if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("installer requires one trusted SSH public key")
	}
	signature, err := readArtifact(signaturePath, maxSigningBytes)
	if err != nil {
		return nil, fmt.Errorf("installer signature: %w", err)
	}
	artifact, err := readArtifact(artifactPath, maxInstallerBytes)
	if err != nil {
		return nil, fmt.Errorf("installer artifact: %w", err)
	}
	if err := verifyInstallerSignature(artifact, signature, publicKey); err != nil {
		return nil, err
	}
	return &Installer{Artifact: artifact, Signature: signature}, nil
}

// MatchesHelperDigest ties the SSH readiness response to one of the payloads
// named in the verified installer header.
func (i *Installer) MatchesHelperDigest(digest string) bool {
	if !validHelperDigest(digest) {
		return false
	}
	lines := strings.SplitN(string(i.Artifact[:min(len(i.Artifact), 256)]), "\n", 5)
	if len(lines) < 4 || lines[0] != "#!/bin/sh" {
		return false
	}
	amd64, amdOK := strings.CutPrefix(lines[1], "# patchdeck-helper-amd64-sha256: ")
	arm64, armOK := strings.CutPrefix(lines[2], "# patchdeck-helper-arm64-sha256: ")
	return amdOK && armOK && validHelperDigest(amd64) && validHelperDigest(arm64) &&
		(digest == amd64 || digest == arm64)
}

func readArtifact(path string, limit int64) ([]byte, error) {
	// Avoid opening a FIFO. Packaging paths must resolve to regular files.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit || info.Size() == 0 {
		return nil, errors.New("expected a nonempty regular file within the size limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > limit {
		return nil, errors.New("file is empty or exceeds the size limit")
	}
	return data, nil
}

func verifyInstallerSignature(data, armored []byte, key ssh.PublicKey) error {
	invalid := errors.New("installer signature verification failed")
	const magic = "SSHSIG"
	block, rest := pem.Decode(armored)
	if block == nil || block.Type != "SSH SIGNATURE" || len(block.Headers) != 0 ||
		!bytes.HasPrefix(armored, []byte("-----BEGIN SSH SIGNATURE-----")) ||
		len(bytes.TrimSpace(rest)) != 0 || !bytes.HasPrefix(block.Bytes, []byte(magic)) {
		return invalid
	}
	var envelope struct {
		Version   uint32
		PublicKey []byte
		Namespace string
		Reserved  string
		Hash      string
		Signature []byte
	}
	if err := ssh.Unmarshal(block.Bytes[len(magic):], &envelope); err != nil || envelope.Version != 1 ||
		envelope.Namespace != installerNamespace || !bytes.Equal(envelope.PublicKey, key.Marshal()) {
		return invalid
	}
	var digest []byte
	switch envelope.Hash {
	case "sha256":
		sum := sha256.Sum256(data)
		digest = sum[:]
	case "sha512":
		sum := sha512.Sum512(data)
		digest = sum[:]
	default:
		return invalid
	}
	var signature ssh.Signature
	if err := ssh.Unmarshal(envelope.Signature, &signature); err != nil || signature.Format == ssh.KeyAlgoRSA || len(signature.Rest) != 0 {
		return invalid
	}
	fields := struct {
		Namespace string
		Reserved  string
		Hash      string
		Digest    []byte
	}{envelope.Namespace, envelope.Reserved, envelope.Hash, digest}
	if err := key.Verify(append([]byte(magic), ssh.Marshal(fields)...), &signature); err != nil {
		return invalid
	}
	return nil
}
