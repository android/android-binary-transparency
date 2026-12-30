package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/android/android-binary-transparency/verifier_tools/verify/internal/tiles"
	"github.com/google/go-cmp/cmp"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// fakeLog serves a small signed transparency log over HTTP: a checkpoint,
// hash tiles and either Tessera entry tiles or a legacy package_info.txt.
type fakeLog struct {
	t          *testing.T
	origin     string
	tessera    bool
	tileHeight int
	entries    [][]byte
	// corruptHashTiles serves zeroed hash tiles, so inclusion proofs fail.
	corruptHashTiles bool
	// failHashTiles makes hash tile requests return HTTP 500.
	failHashTiles bool
	// failFirstEntryTile makes the oldest Tessera entry tile return HTTP 500.
	failFirstEntryTile bool
	// shortFirstEntryTile makes the oldest Tessera entry tile return a 1-entry bundle.
	shortFirstEntryTile bool
	// failInfoFile makes legacy package_info.txt return HTTP 500.
	failInfoFile bool
	// truncateInfoFile serves only the first 2 records of legacy package_info.txt.
	truncateInfoFile bool
	// failCheckpoint makes /checkpoint return HTTP 404.
	failCheckpoint bool
	// corruptCheckpointSig signs /checkpoint with a different key.
	corruptCheckpointSig bool
	// onCheckpointRequest runs inside the /checkpoint handler before waiting
	// for the client to disconnect without replying.
	onCheckpointRequest func()

	server              *httptest.Server
	verifier            note.Verifier
	checkpointRequests  atomic.Int64
	infoFileRequests    atomic.Int64
	entryTileRequests   atomic.Int64
	hashes              []tlog.Hash
	rootHashBase64      string
	signedCheckpointTxt []byte
	badSignedCheckpoint []byte
}

func (l *fakeLog) readHashes(indices []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indices))
	for i, idx := range indices {
		if idx >= int64(len(l.hashes)) {
			return nil, fmt.Errorf("no stored hash %d", idx)
		}
		out[i] = l.hashes[idx]
	}
	return out, nil
}

func (l *fakeLog) start() *fakeLog {
	l.t.Helper()
	for i, e := range l.entries {
		hs, err := tlog.StoredHashes(int64(i), e, tlog.HashReaderFunc(l.readHashes))
		if err != nil {
			l.t.Fatalf("StoredHashes: %v", err)
		}
		l.hashes = append(l.hashes, hs...)
	}
	root, err := tlog.TreeHash(int64(len(l.entries)), tlog.HashReaderFunc(l.readHashes))
	if err != nil {
		l.t.Fatalf("TreeHash: %v", err)
	}

	name := strings.TrimSuffix(l.origin, "\n")
	skey, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		l.t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		l.t.Fatalf("NewSigner: %v", err)
	}
	if l.verifier, err = note.NewVerifier(vkey); err != nil {
		l.t.Fatalf("NewVerifier: %v", err)
	}
	l.rootHashBase64 = base64.StdEncoding.EncodeToString(root[:])
	text := fmt.Sprintf("%s%d\n%s\n", l.origin, len(l.entries), l.rootHashBase64)
	if l.signedCheckpointTxt, err = note.Sign(&note.Note{Text: text}, signer); err != nil {
		l.t.Fatalf("Sign: %v", err)
	}
	otherSkey, _, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		l.t.Fatalf("GenerateKey (other): %v", err)
	}
	otherSigner, err := note.NewSigner(otherSkey)
	if err != nil {
		l.t.Fatalf("NewSigner (other): %v", err)
	}
	if l.badSignedCheckpoint, err = note.Sign(&note.Note{Text: text}, otherSigner); err != nil {
		l.t.Fatalf("Sign (other): %v", err)
	}

	l.server = httptest.NewServer(http.HandlerFunc(l.serve))
	l.t.Cleanup(l.server.Close)
	return l
}

func (l *fakeLog) pinnedRoot() *pinnedRoot {
	return &pinnedRoot{
		size:       uint64(len(l.entries)),
		hashBase64: l.rootHashBase64,
	}
}

func (l *fakeLog) serve(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/")
	switch {
	case p == "checkpoint":
		l.checkpointRequests.Add(1)
		if l.onCheckpointRequest != nil {
			l.onCheckpointRequest()
			<-r.Context().Done() // Never reply: the client must see the cancellation.
			return
		}
		if l.failCheckpoint {
			http.NotFound(w, r)
			return
		}
		if l.corruptCheckpointSig {
			w.Write(l.badSignedCheckpoint)
			return
		}
		w.Write(l.signedCheckpointTxt)
	case p == PackageInfoFilename && !l.tessera:
		l.infoFileRequests.Add(1)
		if l.failInfoFile {
			http.Error(w, "info file boom", http.StatusInternalServerError)
			return
		}
		entries := l.entries
		if l.truncateInfoFile && len(entries) > 2 {
			entries = entries[:2]
		}
		var records []string
		for i, e := range entries {
			records = append(records, fmt.Sprintf("%d\n%s", i, bytes.TrimSpace(e)))
		}
		w.Write([]byte(strings.Join(records, "\n\n")))
	case strings.HasPrefix(p, "tile/entries/") && l.tessera:
		l.entryTileRequests.Add(1)
		var n, width int
		rest := strings.TrimPrefix(p, "tile/entries/")
		if _, err := fmt.Sscanf(rest, "%03d.p/%d", &n, &width); err != nil {
			if _, err := fmt.Sscanf(rest, "%03d", &n); err != nil {
				http.NotFound(w, r)
				return
			}
			width = 256
		}
		if n == 0 && l.failFirstEntryTile {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		if n == 0 && l.shortFirstEntryTile {
			width = 1
		}
		var buf bytes.Buffer
		for _, e := range l.entries[n*256 : n*256+width] {
			binary.Write(&buf, binary.BigEndian, uint16(len(e)))
			buf.Write(e)
		}
		w.Write(buf.Bytes())
	case strings.HasPrefix(p, "tile/"):
		if l.failHashTiles {
			http.Error(w, "hash tile boom", http.StatusInternalServerError)
			return
		}
		if l.tessera {
			p = fmt.Sprintf("tile/%d/%s", l.tileHeight, strings.TrimPrefix(p, "tile/"))
		}
		tile, err := tlog.ParseTilePath(p)
		if err != nil || tile.H != l.tileHeight {
			http.NotFound(w, r)
			return
		}
		data, err := tlog.ReadTileData(tile, tlog.HashReaderFunc(l.readHashes))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if l.corruptHashTiles {
			data = make([]byte, len(data))
		}
		w.Write(data)
	default:
		http.NotFound(w, r)
	}
}

func (l *fakeLog) target(name string) logTarget {
	target := logTarget{
		name:           name,
		baseURL:        l.server.URL,
		checkpointPath: "checkpoint",
		verifier:       l.verifier,
		tileHeight:     l.tileHeight,
		isTessera:      l.tessera,
	}
	if !l.tessera {
		target.binaryInfoFilenames = []string{PackageInfoFilename}
	}
	return target
}

func testPayload(name string) []byte {
	return []byte(fmt.Sprintf("hash_%s\nSHA256(Signed APK)\n%s\n1\n", name, name))
}

// testLogs returns a Tessera log followed by a legacy log. "both" is in each;
// "new" only in the Tessera log (in its last, partial entry tile); "old" only
// in the legacy log.
func testLogs(t *testing.T, corruptTessera bool) (*fakeLog, *fakeLog) {
	t.Helper()
	tiles.SetCacheDir(t.TempDir())
	t.Cleanup(func() { tiles.SetCacheDir("") })

	var tesseraEntries [][]byte
	for i := 0; i < 300; i++ {
		switch i {
		case 10:
			tesseraEntries = append(tesseraEntries, testPayload("both"))
		case 290:
			tesseraEntries = append(tesseraEntries, testPayload("new"))
		default:
			tesseraEntries = append(tesseraEntries, testPayload(fmt.Sprintf("t%d", i)))
		}
	}
	tessera := (&fakeLog{
		t:                t,
		origin:           "android.transparency.goog/google1p/apk/2026/1\n",
		tessera:          true,
		tileHeight:       8,
		entries:          tesseraEntries,
		corruptHashTiles: corruptTessera,
	}).start()
	legacy := (&fakeLog{
		t:          t,
		origin:     "gstatic.com/android/binary_transparency/google1p/apk/2026/0\n",
		tileHeight: 2,
		entries:    [][]byte{testPayload("l0"), testPayload("both"), testPayload("l2"), testPayload("old"), testPayload("l4")},
	}).start()
	return tessera, legacy
}

func collect(t *testing.T, ctx context.Context, targets []logTarget, payloads [][]byte) (map[int]payloadResult, error) {
	t.Helper()
	got := make(map[int]payloadResult)
	err := verifyPayloads(ctx, targets, payloads, func(r payloadResult) {
		if _, dup := got[r.Index]; dup {
			t.Errorf("result for payload %d emitted twice", r.Index)
		}
		got[r.Index] = r
	})
	return got, err
}

func TestVerifyPayloads(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}

	payloads := [][]byte{
		normalizePayload(testPayload("both")),
		normalizePayload(testPayload("missing")),
		normalizePayload(testPayload("old")),
		normalizePayload(append([]byte("\n  "), testPayload("new")...)),
	}
	got, err := collect(t, context.Background(), targets, payloads)
	if err != nil {
		t.Fatalf("verifyPayloads: %v", err)
	}
	want := map[int]payloadResult{
		// The first log that contains a payload decides.
		0: {Index: 0, Verified: true, Log: "tessera"},
		1: {Index: 1},
		2: {Index: 2, Verified: true, Log: "legacy"},
		3: {Index: 3, Verified: true, Log: "tessera"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("verifyPayloads mismatch (-want +got):\n%s", diff)
	}

	// Each log is consulted once for all payloads.
	if n := tessera.checkpointRequests.Load(); n != 1 {
		t.Errorf("Tessera checkpoint fetched %d times, want 1", n)
	}
	if n := legacy.checkpointRequests.Load(); n != 1 {
		t.Errorf("legacy checkpoint fetched %d times, want 1", n)
	}
	if n := legacy.infoFileRequests.Load(); n != 1 {
		t.Errorf("legacy info file fetched %d times, want 1", n)
	}
	if n := tessera.entryTileRequests.Load(); n != 2 {
		t.Errorf("Tessera entry tiles fetched %d times, want 2", n)
	}
}

func TestVerifyPayloadsSkipsLaterLogsWhenAllFound(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}

	got, err := collect(t, context.Background(), targets, [][]byte{normalizePayload(testPayload("new"))})
	if err != nil {
		t.Fatalf("verifyPayloads: %v", err)
	}
	if want := (payloadResult{Index: 0, Verified: true, Log: "tessera"}); got[0] != want {
		t.Errorf("got %+v, want %+v", got[0], want)
	}
	if n := legacy.checkpointRequests.Load(); n != 0 {
		t.Errorf("legacy checkpoint fetched %d times, want 0", n)
	}
	// "new" is in the last entry tile, so the first tile is never read.
	if n := tessera.entryTileRequests.Load(); n != 1 {
		t.Errorf("Tessera entry tiles fetched %d times, want 1", n)
	}
}

func TestVerifyPayloadsEntryTileErrorMatchesSinglePayloadRuns(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	tessera.failFirstEntryTile = true // Tile 0 holds "both"; tile 1 holds "new".
	targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}

	names := []string{"new", "both", "old", "missing"}
	var payloads [][]byte
	for _, name := range names {
		payloads = append(payloads, normalizePayload(testPayload(name)))
	}
	got, err := collect(t, context.Background(), targets, payloads)
	if err != nil {
		t.Fatalf("verifyPayloads: %v", err)
	}
	// Payloads 0, 1, and 2 are resolved in readable tiles/logs; payload 3
	// could not be conclusively ruled out because Tessera tile 0 failed.
	for i, want := range map[int]payloadResult{
		0: {Index: 0, Verified: true, Log: "tessera"},
		1: {Index: 1, Verified: true, Log: "legacy"},
		2: {Index: 2, Verified: true, Log: "legacy"},
	} {
		if got[i] != want {
			t.Errorf("payload %d = %+v, want %+v", i, got[i], want)
		}
	}
	if r := got[3]; r.Verified || !r.Unchecked || !strings.Contains(r.Error, "could not search all logs:") || !strings.Contains(r.Error, "tessera") {
		t.Errorf("payload 3 = %+v, want Unchecked=true with Tessera search error", r)
	}

	// Each result is what verifying that payload alone gives.
	for i, p := range payloads {
		single, err := collect(t, context.Background(), targets, [][]byte{p})
		if err != nil {
			t.Fatalf("verifyPayloads(%s): %v", names[i], err)
		}
		r := single[0]
		r.Index = i
		if r != got[i] {
			t.Errorf("%s: batch result %+v, single-payload result %+v", names[i], got[i], r)
		}
	}
}

func TestVerifyPayloadsFailedProofIsFinal(t *testing.T) {
	tessera, legacy := testLogs(t, true)
	targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}

	got, err := collect(t, context.Background(), targets, [][]byte{
		normalizePayload(testPayload("both")),
		normalizePayload(testPayload("old")),
	})
	if err != nil {
		t.Fatalf("verifyPayloads: %v", err)
	}
	// "both" is found in the Tessera log, whose Merkle proof fails against the
	// root; it is checked (Unchecked=false), unverified, and final.
	if r := got[0]; r.Verified || r.Unchecked || !strings.Contains(r.Error, msgCheckRecordErrorPrefix) || r.Log != "" {
		t.Errorf("payload 0 = %+v, want Verified=false, Unchecked=false, CheckRecord error", r)
	}
	if want := (payloadResult{Index: 1, Verified: true, Log: "legacy"}); got[1] != want {
		t.Errorf("payload 1 = %+v, want %+v", got[1], want)
	}
}

func TestVerifyPayloadsCancelled(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := collect(t, ctx, targets, [][]byte{normalizePayload(testPayload("missing"))})
	if err == nil {
		t.Errorf("verifyPayloads with cancelled context returned nil error")
	}
	if len(got) != 0 {
		t.Errorf("verifyPayloads with cancelled context emitted %v, want nothing", got)
	}
}

func TestReadPayloads(t *testing.T) {
	for _, tc := range []struct {
		desc    string
		input   string
		want    [][]byte
		wantErr bool
	}{
		{desc: "empty", input: ""},
		{
			desc:  "normalized, blank lines and unknown fields ignored",
			input: "{\"payload\": \"a\\nb\"}\n\n{\"payload\": \"  c\\n\\n\", \"label\": \"x\"}\n",
			want:  [][]byte{[]byte("a\nb\n"), []byte("c\n")},
		},
		{desc: "missing payload", input: "{\"payload\": \"a\"}\n{\"label\": \"x\"}\n", wantErr: true},
		{desc: "malformed", input: "{\"payload\": \"a\"}\nnot json\n", wantErr: true},
		{desc: "wrong type", input: "{\"payload\": 1}\n", wantErr: true},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got, err := readPayloads(strings.NewReader(tc.input))
			if (err != nil) != tc.wantErr {
				t.Fatalf("readPayloads error = %v, wantErr %v", err, tc.wantErr)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("readPayloads mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRunBatch(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}

	dir := t.TempDir()
	path := filepath.Join(dir, "payloads.jsonl")
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, name := range []string{"missing", "old", "new"} {
		enc.Encode(map[string]string{"payload": string(testPayload(name))})
	}
	if err := os.WriteFile(path, in.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if code := runBatch(context.Background(), targets, path, &out); code != 0 {
		t.Fatalf("runBatch exit code = %d, want 0", code)
	}
	got := make(map[int]payloadResult)
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var r payloadResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("output line %q: %v", line, err)
		}
		got[r.Index] = r
	}
	want := map[int]payloadResult{
		0: {Index: 0},
		1: {Index: 1, Verified: true, Log: "legacy"},
		2: {Index: 2, Verified: true, Log: "tessera"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("runBatch results mismatch (-want +got):\n%s", diff)
	}
	// Optional fields are omitted when empty.
	if !strings.Contains(out.String(), `{"index":0,"verified":false}`) {
		t.Errorf("runBatch output %q lacks compact not-found result", out.String())
	}

	malformed := filepath.Join(dir, "malformed.jsonl")
	os.WriteFile(malformed, []byte("nope\n"), 0o600)
	for _, p := range []string{malformed, filepath.Join(dir, "absent.jsonl")} {
		out.Reset()
		if code := runBatch(context.Background(), targets, p, &out); code != 1 || out.Len() != 0 {
			t.Errorf("runBatch(%s) = %d with output %q, want 1 and no output", filepath.Base(p), code, out.String())
		}
	}
}

func wrongPinnedHash(t *testing.T, validBase64 string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(validBase64)
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	b[0] ^= 0xff
	return base64.StdEncoding.EncodeToString(b)
}

func TestRunFetchEntriesPinnedRoot(t *testing.T) {
	t.Run("matching pin succeeds", func(t *testing.T) {
		tessera, legacy := testLogs(t, false)
		legacyTarget := legacy.target("legacy")
		legacyTarget.pinnedRoot = legacy.pinnedRoot()
		targets := []logTarget{tessera.target("tessera"), legacyTarget}

		if err := runFetchEntries(context.Background(), targets, 2); err != nil {
			t.Fatalf("runFetchEntries: %v", err)
		}
		if n := legacy.infoFileRequests.Load(); n != 1 {
			t.Errorf("legacy info file fetched %d times, want 1", n)
		}
	})

	for _, tc := range []struct {
		name      string
		mutatePin func(p *pinnedRoot)
	}{
		{
			name:      "wrong size",
			mutatePin: func(p *pinnedRoot) { p.size++ },
		},
		{
			name:      "wrong hash",
			mutatePin: func(p *pinnedRoot) { p.hashBase64 = wrongPinnedHash(t, p.hashBase64) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tessera, legacy := testLogs(t, false)
			pin := legacy.pinnedRoot()
			tc.mutatePin(pin)
			legacyTarget := legacy.target("legacy")
			legacyTarget.pinnedRoot = pin
			targets := []logTarget{tessera.target("tessera"), legacyTarget}

			err := runFetchEntries(context.Background(), targets, 2)
			if !errors.Is(err, errPinnedRootMismatch) {
				t.Fatalf("runFetchEntries(%s) = %v, want error wrapping %v", tc.name, err, errPinnedRootMismatch)
			}
			if n := legacy.infoFileRequests.Load(); n != 0 {
				t.Errorf("legacy info file fetched %d times on pin mismatch, want 0", n)
			}
		})
	}
}

func TestVerifyPayloadsPinnedRootMatch(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	legacyTarget := legacy.target("legacy")
	legacyTarget.pinnedRoot = legacy.pinnedRoot()
	targets := []logTarget{tessera.target("tessera"), legacyTarget}

	got, err := collect(t, context.Background(), targets, [][]byte{
		normalizePayload(testPayload("new")),
		normalizePayload(testPayload("old")),
		normalizePayload(testPayload("missing")),
	})
	if err != nil {
		t.Fatalf("verifyPayloads: %v", err)
	}
	want := map[int]payloadResult{
		0: {Index: 0, Verified: true, Log: "tessera"},
		1: {Index: 1, Verified: true, Log: "legacy"},
		2: {Index: 2},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("verifyPayloads mismatch (-want +got):\n%s", diff)
	}
}

func TestVerifyPayloadsPinnedRootMismatchAborts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mutatePin func(p *pinnedRoot)
	}{
		{
			name:      "batch wrong size",
			mutatePin: func(p *pinnedRoot) { p.size++ },
		},
		{
			name:      "batch wrong hash",
			mutatePin: func(p *pinnedRoot) { p.hashBase64 = wrongPinnedHash(t, p.hashBase64) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tessera, legacy := testLogs(t, false)
			pin := legacy.pinnedRoot()
			tc.mutatePin(pin)
			legacyTarget := legacy.target("legacy")
			legacyTarget.pinnedRoot = pin
			targets := []logTarget{tessera.target("tessera"), legacyTarget}

			got, err := collect(t, context.Background(), targets, [][]byte{
				normalizePayload(testPayload("new")),
				normalizePayload(testPayload("old")),
				normalizePayload(testPayload("missing")),
			})
			if !errors.Is(err, errPinnedRootMismatch) {
				t.Fatalf("verifyPayloads = %v, want error wrapping %v", err, errPinnedRootMismatch)
			}
			// Payload 0 was verified in Tessera before legacy was consulted;
			// remaining payloads must not be emitted as not found.
			want := map[int]payloadResult{
				0: {Index: 0, Verified: true, Log: "tessera"},
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("emitted results mismatch (-want +got):\n%s", diff)
			}
			if n := legacy.infoFileRequests.Load(); n != 0 {
				t.Errorf("legacy info file fetched %d times, want 0", n)
			}
		})
	}

	t.Run("single payload falling through to mismatched legacy", func(t *testing.T) {
		tessera, legacy := testLogs(t, false)
		pin := legacy.pinnedRoot()
		pin.size++
		legacyTarget := legacy.target("legacy")
		legacyTarget.pinnedRoot = pin
		targets := []logTarget{tessera.target("tessera"), legacyTarget}

		got, err := collect(t, context.Background(), targets, [][]byte{
			normalizePayload(testPayload("old")),
		})
		if !errors.Is(err, errPinnedRootMismatch) {
			t.Fatalf("verifyPayloads = %v, want error wrapping %v", err, errPinnedRootMismatch)
		}
		if len(got) != 0 {
			t.Errorf("emitted %v, want nothing", got)
		}
		if n := legacy.infoFileRequests.Load(); n != 0 {
			t.Errorf("legacy info file fetched %d times, want 0", n)
		}
	})

	t.Run("mismatched pin on first target does not consult second target", func(t *testing.T) {
		first, second := testLogs(t, false)
		pin := first.pinnedRoot()
		pin.hashBase64 = wrongPinnedHash(t, pin.hashBase64)
		firstTarget := first.target("first")
		firstTarget.pinnedRoot = pin
		targets := []logTarget{firstTarget, second.target("second")}

		got, err := collect(t, context.Background(), targets, [][]byte{
			normalizePayload(testPayload("old")),
		})
		if !errors.Is(err, errPinnedRootMismatch) {
			t.Fatalf("verifyPayloads = %v, want error wrapping %v", err, errPinnedRootMismatch)
		}
		if len(got) != 0 {
			t.Errorf("emitted %v, want nothing", got)
		}
		if n := second.checkpointRequests.Load(); n != 0 {
			t.Errorf("second checkpoint fetched %d times, want 0", n)
		}
	})
}

func TestVerifyPayloadsSkipsPinnedFallbackWhenAllVerified(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	pin := legacy.pinnedRoot()
	pin.size++
	legacyTarget := legacy.target("legacy")
	legacyTarget.pinnedRoot = pin
	targets := []logTarget{tessera.target("tessera"), legacyTarget}

	got, err := collect(t, context.Background(), targets, [][]byte{
		normalizePayload(testPayload("new")),
	})
	if err != nil {
		t.Fatalf("verifyPayloads: %v", err)
	}
	want := map[int]payloadResult{
		0: {Index: 0, Verified: true, Log: "tessera"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("verifyPayloads mismatch (-want +got):\n%s", diff)
	}
	if n := legacy.checkpointRequests.Load(); n != 0 {
		t.Errorf("legacy checkpoint fetched %d times, want 0", n)
	}
}

func TestVerifyPayloadsUnreadableCheckpointFallback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(l *fakeLog)
	}{
		{
			name:      "pinned target with HTTP 404 checkpoint",
			configure: func(l *fakeLog) { l.failCheckpoint = true },
		},
		{
			name:      "pinned target with wrongly signed checkpoint",
			configure: func(l *fakeLog) { l.corruptCheckpointSig = true },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tessera, legacy := testLogs(t, false)
			tc.configure(legacy)
			legacyTarget := legacy.target("legacy")
			legacyTarget.pinnedRoot = legacy.pinnedRoot()
			targets := []logTarget{tessera.target("tessera"), legacyTarget}

			got, err := collect(t, context.Background(), targets, [][]byte{
				normalizePayload(testPayload("old")),
				normalizePayload(testPayload("missing")),
			})
			if err != nil {
				t.Fatalf("verifyPayloads: %v", err)
			}
			want := map[int]payloadResult{
				0: {Index: 0, Verified: true, Log: "legacy"},
				1: {Index: 1},
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("verifyPayloads mismatch (-want +got):\n%s", diff)
			}
		})
	}

	t.Run("unpinned target with HTTP 404 checkpoint marks unresolved payloads unchecked", func(t *testing.T) {
		tessera, legacy := testLogs(t, false)
		tessera.failCheckpoint = true
		targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}

		got, err := collect(t, context.Background(), targets, [][]byte{
			normalizePayload(testPayload("new")),
			normalizePayload(testPayload("old")),
		})
		if err != nil {
			t.Fatalf("verifyPayloads: %v", err)
		}
		if r := got[0]; r.Verified || !r.Unchecked || !strings.Contains(r.Error, "could not read or verify checkpoint") || !strings.Contains(r.Error, "tessera") {
			t.Errorf("payload 0 = %+v, want Unchecked=true with checkpoint error", r)
		}
		if want := (payloadResult{Index: 1, Verified: true, Log: "legacy"}); got[1] != want {
			t.Errorf("payload 1 = %+v, want %+v", got[1], want)
		}
	})

	t.Run("cancelled in flight during pinned checkpoint fetch does not fall back", func(t *testing.T) {
		_, legacy := testLogs(t, false)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		legacy.onCheckpointRequest = cancel

		legacyTarget := legacy.target("legacy")
		legacyTarget.pinnedRoot = legacy.pinnedRoot()

		got, err := collect(t, ctx, []logTarget{legacyTarget}, [][]byte{
			normalizePayload(testPayload("old")),
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("verifyPayloads = %v, want %v", err, context.Canceled)
		}
		if len(got) != 0 {
			t.Errorf("emitted %v, want nothing", got)
		}
		if n := legacy.infoFileRequests.Load(); n != 0 {
			t.Errorf("legacy info file fetched %d times, want 0", n)
		}
	})
}

func TestRunBatchPinnedRootMismatch(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	pin := legacy.pinnedRoot()
	pin.hashBase64 = wrongPinnedHash(t, pin.hashBase64)
	legacyTarget := legacy.target("legacy")
	legacyTarget.pinnedRoot = pin
	targets := []logTarget{tessera.target("tessera"), legacyTarget}

	dir := t.TempDir()
	path := filepath.Join(dir, "payloads.jsonl")
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, name := range []string{"missing", "old", "new"} {
		enc.Encode(map[string]string{"payload": string(testPayload(name))})
	}
	if err := os.WriteFile(path, in.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	var out bytes.Buffer
	if code := runBatch(context.Background(), targets, path, &out); code != ExitCodePinnedRootMismatch {
		t.Fatalf("runBatch exit code = %d, want %d", code, ExitCodePinnedRootMismatch)
	}

	// Only payload 2 ("new"), verified in Tessera before the mismatched shard,
	// should be emitted; payloads 0 and 1 must not be emitted as not found.
	got := make(map[int]payloadResult)
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var r payloadResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("output line %q: %v", line, err)
		}
		got[r.Index] = r
	}
	want := map[int]payloadResult{
		2: {Index: 2, Verified: true, Log: "tessera"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("runBatch emitted results mismatch (-want +got):\n%s", diff)
	}

	// Protect the exact stderr substring Uraniborg matches on pin mismatch.
	if !strings.Contains(logBuf.String(), "pinned checkpoint root mismatch") {
		t.Errorf("runBatch log output %q does not contain %q", logBuf.String(), "pinned checkpoint root mismatch")
	}
}

func TestVerifyExitCode(t *testing.T) {
	if got := verifyExitCode(errPinnedRootMismatch); got != ExitCodePinnedRootMismatch {
		t.Errorf("verifyExitCode(errPinnedRootMismatch) = %d, want %d", got, ExitCodePinnedRootMismatch)
	}
	wrapped := fmt.Errorf("outer: %w", errPinnedRootMismatch)
	if got := verifyExitCode(wrapped); got != ExitCodePinnedRootMismatch {
		t.Errorf("verifyExitCode(wrapped) = %d, want %d", got, ExitCodePinnedRootMismatch)
	}
	if got := verifyExitCode(context.Canceled); got != 1 {
		t.Errorf("verifyExitCode(context.Canceled) = %d, want 1", got)
	}
}

func TestVerifyPayloadsUnpinnedBadCheckpointSignatureMarksUnchecked(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	tessera.corruptCheckpointSig = true
	targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}

	dir := t.TempDir()
	path := filepath.Join(dir, "payloads.jsonl")
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, name := range []string{"new", "old"} {
		enc.Encode(map[string]string{"payload": string(testPayload(name))})
	}
	if err := os.WriteFile(path, in.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if code := runBatch(context.Background(), targets, path, &out); code != ExitCodeLogUnreadable {
		t.Fatalf("runBatch exit code = %d, want %d", code, ExitCodeLogUnreadable)
	}

	got := make(map[int]payloadResult)
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var r payloadResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("output line %q: %v", line, err)
		}
		got[r.Index] = r
	}
	if r := got[0]; r.Verified || !r.Unchecked ||
		!strings.Contains(r.Error, "could not read or verify checkpoint") ||
		!strings.Contains(r.Error, "failed to verify note signatures") {
		t.Errorf("payload 0 = %+v, want Unchecked=true with signature verification error", r)
	}
	if want := (payloadResult{Index: 1, Verified: true, Log: "legacy"}); got[1] != want {
		t.Errorf("payload 1 = %+v, want %+v", got[1], want)
	}
}

func TestVerifyPayloadsShortEntryTileMarksUncheckedAndRecovers(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	tessera.shortFirstEntryTile = true
	targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}

	dir := t.TempDir()
	path := filepath.Join(dir, "payloads.jsonl")
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, name := range []string{"new", "missing"} {
		enc.Encode(map[string]string{"payload": string(testPayload(name))})
	}
	if err := os.WriteFile(path, in.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// Run 1: short tile 0 must yield ExitCodeLogUnreadable (4) and Unchecked=true
	// for "missing", without caching the short tile.
	var out bytes.Buffer
	if code := runBatch(context.Background(), targets, path, &out); code != ExitCodeLogUnreadable {
		t.Fatalf("run 1 runBatch exit code = %d, want %d", code, ExitCodeLogUnreadable)
	}
	if !strings.Contains(out.String(), `"unchecked":true`) {
		t.Errorf("run 1 output %q missing unchecked flag", out.String())
	}

	// Run 2: server serves valid tile 0; recovery succeeds with exit code 0
	// without clearing the cache.
	tessera.shortFirstEntryTile = false
	out.Reset()
	if code := runBatch(context.Background(), targets, path, &out); code != 0 {
		t.Fatalf("run 2 runBatch exit code = %d, want 0", code)
	}
	if strings.Contains(out.String(), `"unchecked"`) {
		t.Errorf("run 2 output %q unexpectedly contains unchecked", out.String())
	}
}

func TestVerifyPayloadsUnreadableInfoFileMarksUnresolvedUnchecked(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	legacy.failInfoFile = true
	legacyTarget := legacy.target("legacy")
	legacyTarget.pinnedRoot = legacy.pinnedRoot()
	targets := []logTarget{tessera.target("tessera"), legacyTarget}

	got, err := collect(t, context.Background(), targets, [][]byte{
		normalizePayload(testPayload("new")),
		normalizePayload(testPayload("old")),
	})
	if err != nil {
		t.Fatalf("verifyPayloads: %v", err)
	}
	if want := (payloadResult{Index: 0, Verified: true, Log: "tessera"}); got[0] != want {
		t.Errorf("payload 0 = %+v, want %+v", got[0], want)
	}
	if r := got[1]; r.Verified || !r.Unchecked ||
		!strings.Contains(r.Error, "could not search all logs:") ||
		!strings.Contains(r.Error, "legacy") ||
		!strings.Contains(r.Error, PackageInfoFilename) {
		t.Errorf("payload 1 = %+v, want Unchecked=true naming legacy info file", r)
	}
}

func TestVerifyPayloadsUnreadableHashTileMarksUnchecked(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	tessera.failHashTiles = true
	targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}

	got, err := collect(t, context.Background(), targets, [][]byte{
		normalizePayload(testPayload("new")),
		normalizePayload(testPayload("old")),
	})
	if err != nil {
		t.Fatalf("verifyPayloads: %v", err)
	}
	if r := got[0]; r.Verified || !r.Unchecked || !strings.Contains(r.Error, "tlog.ProveRecord") {
		t.Errorf("payload 0 = %+v, want Unchecked=true with tlog.ProveRecord error", r)
	}
	if want := (payloadResult{Index: 1, Verified: true, Log: "legacy"}); got[1] != want {
		t.Errorf("payload 1 = %+v, want %+v", got[1], want)
	}
}

func TestVerifyPayloadsUnreadableSingleTargetLog(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(l *fakeLog)
	}{
		{
			name:      "unreadable checkpoint",
			configure: func(l *fakeLog) { l.failCheckpoint = true },
		},
		{
			name:      "unreadable info file",
			configure: func(l *fakeLog) { l.failInfoFile = true },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, single := testLogs(t, false)
			tc.configure(single)
			targets := []logTarget{single.target("pixel")}

			got, err := collect(t, context.Background(), targets, [][]byte{
				normalizePayload(testPayload("old")),
			})
			if err != nil {
				t.Fatalf("verifyPayloads: %v", err)
			}
			if r := got[0]; r.Verified || !r.Unchecked || !strings.Contains(r.Error, "pixel") {
				t.Errorf("payload 0 = %+v, want Unchecked=true naming pixel", r)
			}
		})
	}
}

func TestRunBatchLogUnreadableExitCodeAndJSON(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	legacy.failInfoFile = true
	targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}

	dir := t.TempDir()
	path := filepath.Join(dir, "payloads.jsonl")
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, name := range []string{"new", "old"} {
		enc.Encode(map[string]string{"payload": string(testPayload(name))})
	}
	if err := os.WriteFile(path, in.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if code := runBatch(context.Background(), targets, path, &out); code != ExitCodeLogUnreadable {
		t.Fatalf("runBatch exit code = %d, want %d", code, ExitCodeLogUnreadable)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d JSON lines (%q), want 2", len(lines), out.String())
	}
	got := make(map[int]payloadResult)
	for _, line := range lines {
		var r payloadResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("output line %q: %v", line, err)
		}
		got[r.Index] = r
		if r.Index == 0 && strings.Contains(line, `"unchecked"`) {
			t.Errorf("verified line %q should omit unchecked", line)
		}
		if r.Index == 1 && !strings.Contains(line, `"unchecked":true`) {
			t.Errorf("unchecked line %q missing unchecked:true", line)
		}
	}
	if want := (payloadResult{Index: 0, Verified: true, Log: "tessera"}); got[0] != want {
		t.Errorf("payload 0 = %+v, want %+v", got[0], want)
	}
	if !got[1].Unchecked || got[1].Error == "" {
		t.Errorf("payload 1 = %+v, want Unchecked=true with non-empty Error", got[1])
	}
}

func TestVerifyPayloadsTruncatedInfoFileMarksUncheckedAndRecovers(t *testing.T) {
	tessera, legacy := testLogs(t, false)
	legacy.truncateInfoFile = true // Serves 2 of 5 records, cut cleanly between records.
	legacyTarget := legacy.target("legacy")
	legacyTarget.pinnedRoot = legacy.pinnedRoot()
	targets := []logTarget{tessera.target("tessera"), legacyTarget}

	dir := t.TempDir()
	path := filepath.Join(dir, "payloads.jsonl")
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	// "old" is at index 3 in legacy (cut off by truncation).
	for _, name := range []string{"new", "old"} {
		enc.Encode(map[string]string{"payload": string(testPayload(name))})
	}
	if err := os.WriteFile(path, in.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// Run 1: truncated info file must mark "old" unchecked, exit 4, and evict
	// the truncated cache file.
	var out bytes.Buffer
	if code := runBatch(context.Background(), targets, path, &out); code != ExitCodeLogUnreadable {
		t.Fatalf("run 1 runBatch exit code = %d, want %d", code, ExitCodeLogUnreadable)
	}
	if !strings.Contains(out.String(), `"unchecked":true`) || !strings.Contains(out.String(), "have 2 records, want at least 5") {
		t.Errorf("run 1 output %q missing unchecked record-count error", out.String())
	}

	// Run 2: server serves full info file; recovery succeeds with exit 0
	// without manually clearing the cache.
	legacy.truncateInfoFile = false
	out.Reset()
	if code := runBatch(context.Background(), targets, path, &out); code != 0 {
		t.Fatalf("run 2 runBatch exit code = %d, want 0", code)
	}
	got := make(map[int]payloadResult)
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var r payloadResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("output line %q: %v", line, err)
		}
		got[r.Index] = r
	}
	want := map[int]payloadResult{
		0: {Index: 0, Verified: true, Log: "tessera"},
		1: {Index: 1, Verified: true, Log: "legacy"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("run 2 results mismatch (-want +got):\n%s", diff)
	}
}

func TestRunSinglePayloadExitCodes(t *testing.T) {
	writePayload := func(t *testing.T, p []byte) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "payload.txt")
		if err := os.WriteFile(path, p, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("verified returns 0", func(t *testing.T) {
		tessera, legacy := testLogs(t, false)
		targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}
		if code := runSinglePayload(context.Background(), targets, writePayload(t, testPayload("new"))); code != 0 {
			t.Errorf("runSinglePayload(verified) = %d, want 0", code)
		}
	})

	t.Run("cleanly absent returns 1", func(t *testing.T) {
		tessera, legacy := testLogs(t, false)
		targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}
		if code := runSinglePayload(context.Background(), targets, writePayload(t, testPayload("missing"))); code != 1 {
			t.Errorf("runSinglePayload(missing) = %d, want 1", code)
		}
	})

	t.Run("CheckRecord mismatch returns 1", func(t *testing.T) {
		tessera, legacy := testLogs(t, true)
		targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}
		if code := runSinglePayload(context.Background(), targets, writePayload(t, testPayload("both"))); code != 1 {
			t.Errorf("runSinglePayload(bad proof) = %d, want 1", code)
		}
	})

	t.Run("unchecked payload returns ExitCodeLogUnreadable (4)", func(t *testing.T) {
		tessera, legacy := testLogs(t, false)
		legacy.failInfoFile = true
		targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}
		if code := runSinglePayload(context.Background(), targets, writePayload(t, testPayload("old"))); code != ExitCodeLogUnreadable {
			t.Errorf("runSinglePayload(unchecked) = %d, want %d", code, ExitCodeLogUnreadable)
		}
	})

	t.Run("pinned root mismatch returns ExitCodePinnedRootMismatch (3)", func(t *testing.T) {
		tessera, legacy := testLogs(t, false)
		pin := legacy.pinnedRoot()
		pin.size++
		legacyTarget := legacy.target("legacy")
		legacyTarget.pinnedRoot = pin
		targets := []logTarget{tessera.target("tessera"), legacyTarget}
		if code := runSinglePayload(context.Background(), targets, writePayload(t, testPayload("old"))); code != ExitCodePinnedRootMismatch {
			t.Errorf("runSinglePayload(pin mismatch) = %d, want %d", code, ExitCodePinnedRootMismatch)
		}
	})
}

func TestRunFetchExitCodes(t *testing.T) {
	t.Run("matching pin returns 0", func(t *testing.T) {
		tessera, legacy := testLogs(t, false)
		legacyTarget := legacy.target("legacy")
		legacyTarget.pinnedRoot = legacy.pinnedRoot()
		targets := []logTarget{tessera.target("tessera"), legacyTarget}
		if code := runFetch(context.Background(), targets, 2); code != 0 {
			t.Errorf("runFetch(matching pin) = %d, want 0", code)
		}
	})

	t.Run("unreadable checkpoint returns 1", func(t *testing.T) {
		tessera, legacy := testLogs(t, false)
		legacy.failCheckpoint = true
		targets := []logTarget{tessera.target("tessera"), legacy.target("legacy")}
		if code := runFetch(context.Background(), targets, 2); code != 1 {
			t.Errorf("runFetch(unreadable checkpoint) = %d, want 1", code)
		}
	})

	t.Run("pinned root mismatch returns ExitCodePinnedRootMismatch (3)", func(t *testing.T) {
		tessera, legacy := testLogs(t, false)
		pin := legacy.pinnedRoot()
		pin.hashBase64 = wrongPinnedHash(t, pin.hashBase64)
		legacyTarget := legacy.target("legacy")
		legacyTarget.pinnedRoot = pin
		targets := []logTarget{tessera.target("tessera"), legacyTarget}
		if code := runFetch(context.Background(), targets, 2); code != ExitCodePinnedRootMismatch {
			t.Errorf("runFetch(pin mismatch) = %d, want %d", code, ExitCodePinnedRootMismatch)
		}
	})
}
