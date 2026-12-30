package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/android/android-binary-transparency/verifier_tools/verify/internal/checkpoint"
)

func TestResolveTargetsGoogle1PCode(t *testing.T) {
	targets, err := resolveTargets("google_1p_code")
	if err != nil {
		t.Fatalf("resolveTargets(\"google_1p_code\") returned unexpected error: %v", err)
	}

	if len(targets) != 2 {
		t.Fatalf("got %d targets for google_1p_code, want 2", len(targets))
	}

	// Target 0: 2026/01 shard (primary, tileHeight 8)
	t0 := targets[0]
	if t0.name != "google_1p_code (2026/01)" {
		t.Errorf("targets[0].name = %q, want %q", t0.name, "google_1p_code (2026/01)")
	}
	if t0.baseURL != LogBaseURLG1PJWT202601 {
		t.Errorf("targets[0].baseURL = %q, want %q", t0.baseURL, LogBaseURLG1PJWT202601)
	}
	if t0.checkpointPath != "checkpoint.txt" {
		t.Errorf("targets[0].checkpointPath = %q, want %q", t0.checkpointPath, "checkpoint.txt")
	}
	if t0.verifier.Name() != KeyNameForVerifierG1PJWT202601 {
		t.Errorf("targets[0].verifier.Name() = %q, want %q", t0.verifier.Name(), KeyNameForVerifierG1PJWT202601)
	}
	if t0.tileHeight != 8 {
		t.Errorf("targets[0].tileHeight = %d, want 8", t0.tileHeight)
	}
	if t0.isTessera {
		t.Errorf("targets[0].isTessera = true, want false")
	}
	if len(t0.binaryInfoFilenames) != 1 || t0.binaryInfoFilenames[0] != PackageInfoFilename {
		t.Errorf("targets[0].binaryInfoFilenames = %v, want [%q]", t0.binaryInfoFilenames, PackageInfoFilename)
	}

	// Target 1: legacy developers.google.com shard (fallback, tileHeight 1)
	t1 := targets[1]
	if t1.name != "google_1p_code (legacy)" {
		t.Errorf("targets[1].name = %q, want %q", t1.name, "google_1p_code (legacy)")
	}
	if t1.baseURL != LogBaseURLG1PJWT {
		t.Errorf("targets[1].baseURL = %q, want %q", t1.baseURL, LogBaseURLG1PJWT)
	}
	if t1.checkpointPath != "checkpoint.txt" {
		t.Errorf("targets[1].checkpointPath = %q, want %q", t1.checkpointPath, "checkpoint.txt")
	}
	if t1.verifier.Name() != KeyNameForVerifierG1PJWT {
		t.Errorf("targets[1].verifier.Name() = %q, want %q", t1.verifier.Name(), KeyNameForVerifierG1PJWT)
	}
	if t1.tileHeight != 1 {
		t.Errorf("targets[1].tileHeight = %d, want 1", t1.tileHeight)
	}
	if t1.isTessera {
		t.Errorf("targets[1].isTessera = true, want false")
	}
	if len(t1.binaryInfoFilenames) != 1 || t1.binaryInfoFilenames[0] != PackageInfoFilename {
		t.Errorf("targets[1].binaryInfoFilenames = %v, want [%q]", t1.binaryInfoFilenames, PackageInfoFilename)
	}

	// Both targets use the same embedded public key so their 4-byte key hashes must match.
	if t0.verifier.KeyHash() != t1.verifier.KeyHash() {
		t.Errorf("expected identical key hash for both google_1p_code targets: got %x vs %x",
			t0.verifier.KeyHash(), t1.verifier.KeyHash())
	}
}

func TestGoogle1PCodeCheckpointSignatureVerification(t *testing.T) {
	// Real signed checkpoints from the 2026/01 shard and the legacy log.
	const signedCheckpoint202601 = "gstatic.com/android/binary_transparency/google1p/jwt/0\n" +
		"234\n" +
		"HpW7vHFFioFiMf0IglK1B3MLk80iaGOC6Ud6Etq038U=\n" +
		"\n" +
		"— gstatic.com/android/binary_transparency/google1p/jwt/0 qsuhszBFAiEAomG6In9+okg+Pj1Jw4JpWfignNeNXQweJxoYf9q59GMCIEyy/Ebu096WrCsT9L0Dv5D1EBHzqNQ26A1XcnNESPKX\n"

	const signedCheckpointLegacy = "developers.google.com/android/binary_transparency/google1p/0\n" +
		"134\n" +
		"WddUpZSJPJPm93SLwoCdKv+oJqPEqie52TZTIVNOhok=\n" +
		"\n" +
		"— developers.google.com/android/binary_transparency/google1p/0 qsuhszBEAiBA1NO/xnL4++iXFVwPhRsNU6AWDPEtOvDJQL3OuqCBOwIgbyMsA1l2yLvPUq8CoMNBf4E88l4XjlW4YanDLn5HRRI=\n"

	targets, err := resolveTargets("google_1p_code")
	if err != nil {
		t.Fatalf("resolveTargets(\"google_1p_code\") failed: %v", err)
	}

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/2026/01/checkpoint.txt":
			w.Write([]byte(signedCheckpoint202601))
		case "/legacy/checkpoint.txt":
			w.Write([]byte(signedCheckpointLegacy))
		default:
			http.NotFound(w, r)
		}
	}))
	defer s.Close()

	// Verify 2026/01 checkpoint with targets[0].verifier
	root202601, err := checkpoint.FromURLWithPath(s.URL+"/2026/01", "checkpoint.txt", targets[0].verifier)
	if err != nil {
		t.Fatalf("failed to verify 2026/01 checkpoint with targets[0].verifier: %v", err)
	}
	if root202601.Size != 234 {
		t.Errorf("root202601.Size = %d, want 234", root202601.Size)
	}
	// The historical size-234 test fixture predates the sealed size-283 checkpoint.
	if err := checkPinnedRoot(targets[0], root202601); !errors.Is(err, errPinnedRootMismatch) {
		t.Errorf("checkPinnedRoot(targets[0], root202601) = %v, want %v", err, errPinnedRootMismatch)
	}

	// Verify legacy checkpoint with targets[1].verifier
	rootLegacy, err := checkpoint.FromURLWithPath(s.URL+"/legacy", "checkpoint.txt", targets[1].verifier)
	if err != nil {
		t.Fatalf("failed to verify legacy checkpoint with targets[1].verifier: %v", err)
	}
	if rootLegacy.Size != 134 {
		t.Errorf("rootLegacy.Size = %d, want 134", rootLegacy.Size)
	}
	if err := checkPinnedRoot(targets[1], rootLegacy); err != nil {
		t.Errorf("checkPinnedRoot(targets[1], rootLegacy) = %v, want nil", err)
	}

	// Cross-check: targets[0].verifier must reject legacy checkpoint and vice versa
	if _, err := checkpoint.FromURLWithPath(s.URL+"/legacy", "checkpoint.txt", targets[0].verifier); err == nil {
		t.Errorf("expected targets[0].verifier to reject legacy checkpoint, got nil")
	}
	if _, err := checkpoint.FromURLWithPath(s.URL+"/2026/01", "checkpoint.txt", targets[1].verifier); err == nil {
		t.Errorf("expected targets[1].verifier to reject 2026/01 checkpoint, got nil")
	}
}

func TestPinnedRootMismatchErrorString(t *testing.T) {
	// uraniborg/scripts/python/inclusion_proof_check.py relies on these exact
	// exit codes and stderr strings; keep both sides in sync.
	if ExitCodePinnedRootMismatch != 3 {
		t.Errorf("ExitCodePinnedRootMismatch = %d, want 3", ExitCodePinnedRootMismatch)
	}
	if ExitCodeLogUnreadable != 4 {
		t.Errorf("ExitCodeLogUnreadable = %d, want 4", ExitCodeLogUnreadable)
	}
	const wantMismatch = "pinned checkpoint root mismatch"
	if got := errPinnedRootMismatch.Error(); got != wantMismatch {
		t.Errorf("errPinnedRootMismatch.Error() = %q, want %q", got, wantMismatch)
	}
	const wantNotVerified = "FAILURE: payload not verified in any log"
	if msgPayloadNotVerifiedInAnyLog != wantNotVerified {
		t.Errorf("msgPayloadNotVerifiedInAnyLog = %q, want %q", msgPayloadNotVerifiedInAnyLog, wantNotVerified)
	}
	const wantCheckRecord = "inclusion check error in tlog.CheckRecord"
	if msgCheckRecordErrorPrefix != wantCheckRecord {
		t.Errorf("msgCheckRecordErrorPrefix = %q, want %q", msgCheckRecordErrorPrefix, wantCheckRecord)
	}
}

func TestResolveTargetsPinnedRoots(t *testing.T) {
	wantPins := map[string]*pinnedRoot{
		"pixel":                             nil,
		"google_1p_code (2026/01)":          {size: PinnedTreeSizeG1PJWT202601, hashBase64: PinnedRootHashG1PJWT202601},
		"google_1p_code (legacy)":           {size: PinnedTreeSizeG1PJWT, hashBase64: PinnedRootHashG1PJWT},
		"google_1p_apk (2026/02 Tessera)":   nil,
		"google_1p_apk (2026/01)":           {size: PinnedTreeSizeG1PAPK202601, hashBase64: PinnedRootHashG1PAPK202601},
		"mainline_module (2026/02 Tessera)": nil,
		"mainline_module (2026/01)":         {size: PinnedTreeSizeMainlineModule202601, hashBase64: PinnedRootHashMainlineModule202601},
	}

	seen := make(map[string]bool)
	for _, lt := range []string{"pixel", "google_1p_code", "google_1p_apk", "mainline_module"} {
		targets, err := resolveTargets(lt)
		if err != nil {
			t.Fatalf("resolveTargets(%q) failed: %v", lt, err)
		}
		for _, target := range targets {
			seen[target.name] = true
			want, ok := wantPins[target.name]
			if !ok {
				t.Errorf("unexpected target %q in log type %q", target.name, lt)
				continue
			}
			if want == nil {
				if target.pinnedRoot != nil {
					t.Errorf("target %q pinnedRoot = %+v, want nil", target.name, target.pinnedRoot)
				}
				continue
			}
			if target.pinnedRoot == nil {
				t.Errorf("target %q pinnedRoot = nil, want %+v", target.name, want)
				continue
			}
			if *target.pinnedRoot != *want {
				t.Errorf("target %q pinnedRoot = %+v, want %+v", target.name, *target.pinnedRoot, *want)
			}
			decoded, err := base64.StdEncoding.DecodeString(target.pinnedRoot.hashBase64)
			if err != nil {
				t.Errorf("target %q pinned hashBase64 decode error: %v", target.name, err)
				continue
			}
			if len(decoded) != sha256.Size {
				t.Errorf("target %q decoded pinned hash length = %d, want %d", target.name, len(decoded), sha256.Size)
			}
			if reencoded := base64.StdEncoding.EncodeToString(decoded); reencoded != target.pinnedRoot.hashBase64 {
				t.Errorf("target %q hashBase64 %q is not canonical standard base64 (%q)", target.name, target.pinnedRoot.hashBase64, reencoded)
			}
		}
	}
	for name := range wantPins {
		if !seen[name] {
			t.Errorf("expected target %q was not returned by resolveTargets", name)
		}
	}
}

func TestCheckPinnedRoot(t *testing.T) {
	wantHash, err := base64.StdEncoding.DecodeString(PinnedRootHashG1PJWT)
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	wrongHash := append([]byte(nil), wantHash...)
	wrongHash[0] ^= 0xff

	pinnedTarget := logTarget{
		name: "google_1p_code (legacy)",
		pinnedRoot: &pinnedRoot{
			size:       PinnedTreeSizeG1PJWT,
			hashBase64: PinnedRootHashG1PJWT,
		},
	}

	t.Run("unpinned target accepts any root", func(t *testing.T) {
		unpinned := logTarget{name: "pixel"}
		if err := checkPinnedRoot(unpinned, checkpoint.Root{Size: 999, Hash: wrongHash}); err != nil {
			t.Errorf("checkPinnedRoot(unpinned) = %v, want nil", err)
		}
	})

	t.Run("exact match passes", func(t *testing.T) {
		if err := checkPinnedRoot(pinnedTarget, checkpoint.Root{Size: PinnedTreeSizeG1PJWT, Hash: wantHash}); err != nil {
			t.Errorf("checkPinnedRoot(match) = %v, want nil", err)
		}
	})

	for _, tc := range []struct {
		name string
		root checkpoint.Root
	}{
		{name: "wrong size", root: checkpoint.Root{Size: PinnedTreeSizeG1PJWT + 1, Hash: wantHash}},
		{name: "wrong hash", root: checkpoint.Root{Size: PinnedTreeSizeG1PJWT, Hash: wrongHash}},
		{name: "wrong size and hash", root: checkpoint.Root{Size: 1, Hash: wrongHash}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkPinnedRoot(pinnedTarget, tc.root)
			if !errors.Is(err, errPinnedRootMismatch) {
				t.Fatalf("checkPinnedRoot(%s) = %v, want error wrapping %v", tc.name, err, errPinnedRootMismatch)
			}
			if !strings.Contains(err.Error(), pinnedTarget.name) {
				t.Errorf("error %q does not name target %q", err.Error(), pinnedTarget.name)
			}
		})
	}
}

// TestPinnedRootsMatchSignedCheckpoints checks every pin against the final
// signed checkpoint of its archived log, so that a mistyped pin fails here.
func TestPinnedRootsMatchSignedCheckpoints(t *testing.T) {
	signed := map[string]string{
		"google_1p_code (legacy)": "developers.google.com/android/binary_transparency/google1p/0\n134\nWddUpZSJPJPm93SLwoCdKv+oJqPEqie52TZTIVNOhok=\n\n" +
			"— developers.google.com/android/binary_transparency/google1p/0 qsuhszBEAiBA1NO/xnL4++iXFVwPhRsNU6AWDPEtOvDJQL3OuqCBOwIgbyMsA1l2yLvPUq8CoMNBf4E88l4XjlW4YanDLn5HRRI=\n",
		"google_1p_code (2026/01)": "gstatic.com/android/binary_transparency/google1p/jwt/0\n283\nNmIfFdRtoXo3b9XG21glcf44SisPS8zdCWL3zh0DRsg=\n\n" +
			"— gstatic.com/android/binary_transparency/google1p/jwt/0 qsuhszBFAiAta22i/uOuxlLIwpcbQIWyNmEY2PqvosJ8hGf9nwzWYgIhAJimNfQL/qA5ZDngapvkjXGp037pNGbroNTmda0drFn4\n",
		"google_1p_apk (2026/01)": "gstatic.com/android/binary_transparency/google1p/apk/2026/0\n1797152\nIkmuYB2xKKEOLiaQkIho1o9/uGjrKDbk8xa3xXaFeHY=\n\n" +
			"— gstatic.com/android/binary_transparency/google1p/apk/2026/0 Igj1cjBFAiBny5ZQq67/GQUgDw8N1BdgXg0GKv1e1/D/0JuD38B5iQIhAII8nGU0c5oQsix7ojUu2viObwwYVHeKuQZioU96Bo3M\n",
		"mainline_module (2026/01)": "gstatic.com/android/binary_transparency/mainline/modules/2026/0\n818\nC5Ls++i3v7AdJyHABFARskprKfoUPgpILOFTATIxj2k=\n\n" +
			"— gstatic.com/android/binary_transparency/mainline/modules/2026/0 nfLKMTBEAiBUQBpTqxozClGZkItPYLPC2S6INK2NuK02WzBCk+st3QIgYVMoSpV/+f+erRlh35JK6bX/j/n4d1K8sIiloqbeWcE=\n",
	}
	checked := 0
	for _, logType := range []string{"google_1p_code", "google_1p_apk", "mainline_module"} {
		targets, err := resolveTargets(logType)
		if err != nil {
			t.Fatalf("resolveTargets(%q): %v", logType, err)
		}
		for _, target := range targets {
			text, ok := signed[target.name]
			if !ok {
				continue
			}
			checked++
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(text))
			}))
			root, err := checkpoint.FromURLWithPath(s.URL, target.checkpointPath, target.verifier)
			s.Close()
			if err != nil {
				t.Errorf("%s: %v", target.name, err)
			} else if target.pinnedRoot == nil {
				t.Errorf("%s: not pinned", target.name)
			} else if err := checkPinnedRoot(target, root); err != nil {
				t.Error(err)
			}
		}
	}
	if checked != len(signed) {
		t.Errorf("checked %d logs, want %d", checked, len(signed))
	}
}
