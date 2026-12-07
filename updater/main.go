package main

import (
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var Version = "dev"

func main() {
	parseArgs()

	start := time.Now()

	log.Printf("rootca version %s\n", Version)

	if len(signingKeys) > 0 {
		log.Printf("signing unabled using %d keys\n", len(signingKeys))
	}

	validateWorkdir()

	if _, err := os.Stat(".force_update"); err == nil {
		forceUpdate = true
		os.Remove(".force_update")
	}

	metadata, err := readMetadata()
	if err != nil {
		logFatal("Error reading bundle metadata file: %s", err.Error())
	}

	var (
		mozillaMetadata      *VendorMetadata
		microsoftMetadata    *VendorMetadata
		googleMetadata       *VendorMetadata
		appleMetadata        *VendorMetadata
		tlsinspectorMetadata *VendorMetadata
		mozillaChanged       bool
		microsoftChanged     bool
		googleChanged        bool
		appleChanged         bool
		tlsinspectorChanged  bool
	)

	wg := &sync.WaitGroup{}

	wg.Go(func() {
		if metadata != nil {
			mozillaMetadata = &metadata.Mozilla
		}

		newMozillaMetadata, hasChanges, err := buildMozillaBundle(mozillaMetadata)
		if err != nil {
			logFatal("Error updating mozilla bundle: %s", err.Error())
		}

		if hasChanges {
			if err := signBundle(MozillaBundleName); err != nil {
				logFatal("Error signing mozilla bundle: %s", err.Error())
			}
		}

		mozillaMetadata = newMozillaMetadata
		mozillaChanged = hasChanges
	})

	wg.Go(func() {
		if metadata != nil {
			microsoftMetadata = &metadata.Microsoft
		}

		newMicrosoftMetadata, hasChanges, err := buildMicrosoftBundle(microsoftMetadata)
		if err != nil {
			logFatal("Error updating microsoft bundle: %s", err.Error())
		}

		if hasChanges {
			if err := signBundle(MicrosoftBundleName); err != nil {
				logFatal("Error signing microsoft bundle: %s", err.Error())
			}
		}

		microsoftMetadata = newMicrosoftMetadata
		microsoftChanged = hasChanges
	})

	wg.Go(func() {
		if metadata != nil {
			googleMetadata = &metadata.Google
		}

		newGoogleMetadata, hasChanges, err := buildGoogleBundle(googleMetadata)
		if err != nil {
			logFatal("Error updating google bundle: %s", err.Error())
		}

		if hasChanges {
			if err := signBundle(GoogleBundleName); err != nil {
				logFatal("Error signing google bundle: %s", err.Error())
			}
		}

		googleMetadata = newGoogleMetadata
		googleChanged = hasChanges
	})

	wg.Go(func() {
		if metadata != nil {
			appleMetadata = &metadata.Apple
		}

		newAppleMetadata, hasChanges, err := buildAppleBundle(appleMetadata)
		if err != nil {
			logFatal("Error updating apple bundle: %s", err.Error())
		}

		if hasChanges {
			if err := signBundle(AppleBundleName); err != nil {
				logFatal("Error signing apple bundle: %s", err.Error())
			}
		}

		appleMetadata = newAppleMetadata
		appleChanged = hasChanges
	})

	wg.Wait()

	if mozillaChanged || microsoftChanged || googleChanged || appleChanged {
		tlsinspectorChanged = true
	}

	// Early exit
	if !tlsinspectorChanged && metadata != nil && !forceUpdate {
		log.Printf("No changes to upstream bundles")
		return
	}

	// Build TLS Inspector bundle after all others
	if metadata != nil {
		tlsinspectorMetadata = &metadata.TLSInspector
	}
	// TLS Inspector bundle doesn't have upstream so only build it if there's been any changes or it's not been built before
	if tlsinspectorChanged || tlsinspectorMetadata == nil {
		newTLSInspectorMetadata, err := buildTLSInspectorBundle(tlsinspectorMetadata)
		if err != nil {
			logFatal("Error updating tlsinspector bundle: %s", err.Error())
		}
		if err := signBundle(TLSInspectorBundleName); err != nil {
			logFatal("Error signing tlsinspector bundle: %s", err.Error())
		}
		tlsinspectorMetadata = newTLSInspectorMetadata
	}

	newMetadata := BundleMetadata{
		Apple:        *appleMetadata,
		Google:       *googleMetadata,
		Microsoft:    *microsoftMetadata,
		Mozilla:      *mozillaMetadata,
		TLSInspector: *tlsinspectorMetadata,
	}

	if err := writeMetadata(newMetadata); err != nil {
		logFatal("Error writing metadata file: %s", err.Error())
	}

	if len(signingKeys) > 0 {
		if err := signFile(BundleMetadataName); err != nil {
			logFatal("Error signing bundle metadata: %s", err.Error())
		}
	}

	if err := ExportReport(); err != nil {
		logFatal("Error exporting certificate report: %s", err.Error())
	}

	if len(signingKeys) > 0 {
		if err := signFile(ReportFileName); err != nil {
			logFatal("Error signing bundle report: %s", err.Error())
		}
	}

	log.Printf("Finished in %s\n", time.Since(start).String())
}

func validateWorkdir() {
	if workdir == "." {
		return
	}

	info, err := os.Stat(workdir)
	if err != nil && !os.IsNotExist(err) {
		logFatal("Error validating workdir '%s': %s", workdir, err.Error())
	}
	if info != nil && !info.IsDir() {
		logFatal("Workdir is not a directory %s", workdir)
	}
	if os.IsNotExist(err) {
		if err := os.Mkdir(workdir, os.ModePerm); err != nil {
			logFatal("Error creating workdir '%s': %s", workdir, err.Error())
		}
	}
	if err := os.Chdir(workdir); err != nil {
		logFatal("Error moving into workdir '%s': %s", workdir, err.Error())
	}

	wd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	wd, err = filepath.Abs(wd)
	if err != nil {
		panic(err)
	}
	log.Printf("Working in directory %s", wd)
}
