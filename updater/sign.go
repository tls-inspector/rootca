package main

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"os"
)

func signBundle(bundleName string) error {
	if len(signingKeys) == 0 {
		return nil
	}

	if err := signFile(bundleName + ".p7b"); err != nil {
		return fmt.Errorf("sign p7b: %s", err.Error())
	}
	if err := signFile(bundleName + ".pem"); err != nil {
		return fmt.Errorf("sign pem: %s", err.Error())
	}
	if err := signFile(bundleName + ".zip"); err != nil {
		return fmt.Errorf("sign zip: %s", err.Error())
	}
	return nil
}

func signFile(filePath string) error {
	if len(signingKeys) == 0 {
		panic("call to sign file with no signing key")
	}

	if _, err := os.Stat(filePath); err != nil {
		return fmt.Errorf("signFile: %s", err.Error())
	}

	for i, key := range signingKeys {
		privateBlock, _ := pem.Decode(key)
		if privateBlock == nil {
			return fmt.Errorf("signFile: key #%d: private key is not valid PEM", i+1)
		}
		private, err := x509.ParsePKCS8PrivateKey(privateBlock.Bytes)
		if err != nil {
			return fmt.Errorf("signFile: key #%d: private key is not valid: %s", i+1, err.Error())
		}
		if private, ok := private.(*mldsa.PrivateKey); ok {
			if err := signFileWithMLDSAKey(filePath, private); err != nil {
				return err
			}
			continue
		}
		if private, ok := private.(*ecdsa.PrivateKey); ok {
			if err := signFileWithECDSAKey(filePath, private); err != nil {
				return err
			}
			continue
		}
		return fmt.Errorf("signFile: key #%d: unknown key type", i+1)
	}

	return nil
}

func signFileWithECDSAKey(filePath string, private *ecdsa.PrivateKey) error {
	h := sha256.New()
	r, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("signFileWithECDSAKey: unable to open file for reading: %s", err.Error())
	}
	if _, err := io.Copy(h, r); err != nil {
		return fmt.Errorf("signFileWithECDSAKey: unable to copy file to hasher: %s", err.Error())
	}
	hash := h.Sum(nil)

	signature, err := private.Sign(rand.Reader, hash, nil)
	if err != nil {
		return fmt.Errorf("signFileWithECDSAKey: unable to sign hash: %s", err.Error())
	}

	signaturePath := filePath + ".ecdsa.sig"

	if err := os.WriteFile(signaturePath, signature, 0644); err != nil {
		return fmt.Errorf("signFileWithECDSAKey: unable to write signature to file: %s", err.Error())
	}

	log.Printf("Signed %s with ECDSA", filePath)
	return nil
}

func signFileWithMLDSAKey(filePath string, private *mldsa.PrivateKey) error {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("signFileWithMLDSAKey: unable to read file: %s", err.Error())
	}

	signature, err := private.Sign(nil, data, nil)
	if err != nil {
		return fmt.Errorf("signFileWithMLDSAKey: unable to sign hash: %s", err.Error())
	}

	signaturePath := filePath + ".mldsa.sig"

	if err := os.WriteFile(signaturePath, signature, 0644); err != nil {
		return fmt.Errorf("signFileWithMLDSAKey: unable to write signature to file: %s", err.Error())
	}

	log.Printf("Signed %s ML-DSA", filePath)
	return nil
}
