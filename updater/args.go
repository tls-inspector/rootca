package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
)

var forceUpdate = false
var opensslPath = ""
var cabextractPath = ""
var workdir = "bundles"
var signingKeys [][]byte

const (
	envGithubAccessToken = "GITHUB_ACCESS_TOKEN"
)

func parseArgs() {
	args := os.Args
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg[0] == '-' {
			switch arg {
			case "--signing-key":
				if len(args)-1 == i {
					fmt.Fprintf(os.Stderr, "Arg %s requires a value\n", arg)
					os.Exit(1)
				}
				privKeyPath := args[i+1]
				i++
				privKey, err := os.ReadFile(privKeyPath)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error reading private key file %s: %s", privKeyPath, err.Error())
					os.Exit(1)
				}
				signingKeys = append(signingKeys, privKey)
			case "--openssl-path":
				if len(args)-1 == i {
					fmt.Fprintf(os.Stderr, "Arg %s requires a value\n", arg)
					os.Exit(1)
				}
				opensslPath = args[i+1]
				i++
			case "--cabextract-path":
				if len(args)-1 == i {
					fmt.Fprintf(os.Stderr, "Arg %s requires a value\n", arg)
					os.Exit(1)
				}
				cabextractPath = args[i+1]
				i++
			case "--force-update":
				forceUpdate = true
			case "--help":
				fmt.Printf(`Usage %s [options] [workdir]

Workdir: The directory where the bundles will be saved. Defaults to "bundles". Will create the directory if it does not exist.

Options:
 --signing-key       Optionally specify path to a private key file used to sign bundles and metadata. The key must be a
                     PEM-encoded PKCS#8 private key. Currently only ML-DSA and ECDSA keys are supported.
                     Can be specified multiple times, but each key must be a unique type.
 --openssl-path      Optionally specify the path to openssl executable. Defaults to looking in $PATH.
 --cabextract-path   Optionally specify the path to cabextract executable. Defaults to looking in $PATH.
 --force-update      Forcefully trigger an update of all bundles. By default bundles will only be updated if changes are detected.

Environment Variables:
 %s   Specify a Github access token used for read-only API requests.
`, os.Args[0], envGithubAccessToken)
				os.Exit(0)
			default:
				fmt.Fprintf(os.Stderr, "Unknown argument %s\n", arg)
				os.Exit(1)
			}
		} else {
			workdir = arg
		}
	}

	if opensslPath == "" {
		openssl, err := exec.LookPath("openssl")
		if err != nil {
			log.Fatalf("Cannot find openssl in PATH")
		}
		opensslPath = openssl
	}
	if cabextractPath == "" {
		cabextract, err := exec.LookPath("cabextract")
		if err != nil {
			log.Fatalf("Cannot find cabextract in PATH")
		}
		cabextractPath = cabextract
	}
}
