The rootca update tool is a golang application that can be used to maintain a directory of certificate bundles.

### Requirements
 - OpenSSL 3.x
 - `cabextract`
 - `tar`
 - `aea` (⚠️ **macOS only!**)
 - `aa` (⚠️ **macOS only!**)

A macOS device is required to update the Apple bundle, as the bundle is provided in a Apple-proprietary encrypted format
that required macOS-only tools to decrypt and extract.

We're aware this is a significant limitation and are looking into fixing it, but we can not provide a timeline yet.

### Usage

```
Usage rootca [options] [workdir]

Workdir: The directory where the bundles will be saved. Defaults to "bundles". Will create the directory if it does not exist.

Options:
 --signing-key       Optionally specify path to a private key file used to sign bundles and metadata. The key must be a
                     PEM-encoded PKCS#8 private key. Currently only ML-DSA and ECDSA keys are supported.
                     Can be specified multiple times, but each key must be a unique type.
 --openssl-path      Optionally specify the path to openssl executable. Defaults to looking in $PATH.
 --cabextract-path   Optionally specify the path to cabextract executable. Defaults to looking in $PATH.
 --force-update      Forcefully trigger an update of all bundles. By default bundles will only be updated if changes are detected.

Environment Variables:
 GITHUB_ACCESS_TOKEN   Specify a Github access token used for read-only API requests.
```
