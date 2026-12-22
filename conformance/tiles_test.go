// Package conformance checks the directories that `tlog export` writes with
// an independent implementation of C2SP tlog-tiles: the client and the
// integrity checker of Tessera (https://github.com/transparency-dev/tessera),
// which read them from a static HTTP file server.
//
// Run it with the path of the binary to test:
//
//	cargo build --release
//	cd conformance
//	TLOG=../target/release/tlog go test -v
package conformance

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api"
	"github.com/transparency-dev/tessera/client"
	"github.com/transparency-dev/tessera/fsck"
	"golang.org/x/mod/sumdb/note"
)

const origin = "example.com/conformance"

// testLog is a log that the tlog binary maintains and exports.
type testLog struct {
	t        *testing.T
	dir      string // the log
	out      string // what it is exported to
	entries  [][]byte
	verifier note.Verifier
	fetcher  *client.HTTPFetcher
}

func newLog(t *testing.T) *testLog {
	l := &testLog{t: t, dir: filepath.Join(t.TempDir(), "log"), out: t.TempDir()}
	l.tlog(nil, "init", l.dir, "--origin", origin)
	vkey, err := os.ReadFile(filepath.Join(l.dir, "verifier.key"))
	if err != nil {
		t.Fatal(err)
	}
	if l.verifier, err = note.NewVerifier(strings.TrimSpace(string(vkey))); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.FileServer(http.Dir(l.out)))
	t.Cleanup(server.Close)
	root, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if l.fetcher, err = client.NewHTTPFetcher(root, server.Client()); err != nil {
		t.Fatal(err)
	}
	return l
}

// tlog runs the binary under test.
func (l *testLog) tlog(stdin []byte, args ...string) {
	l.t.Helper()
	bin := os.Getenv("TLOG")
	if bin == "" {
		l.t.Fatal("set TLOG to the path of the tlog binary")
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		l.t.Fatalf("tlog %v: %v\n%s", args, err, out)
	}
}

// grow appends entries of different lengths until the log has size entries,
// and exports it. The first entry is the largest one that fits in a bundle.
// It returns how long the export took.
func (l *testLog) grow(size int) time.Duration {
	l.t.Helper()
	if len(l.entries) == 0 {
		random := make([]byte, 65535)
		rand.NewChaCha8([32]byte{}).Read(random)
		file := filepath.Join(l.t.TempDir(), "entry")
		if err := os.WriteFile(file, random, 0o644); err != nil {
			l.t.Fatal(err)
		}
		l.tlog(nil, "append", l.dir, file)
		l.entries = append(l.entries, random)
	}
	if old := len(l.entries); old < size {
		for i := old; i < size; i++ {
			// Every fifth entry is empty.
			l.entries = append(l.entries, bytes.Repeat(fmt.Appendf(nil, "entry %d ", i), i%5))
		}
		lines := append(bytes.Join(l.entries[old:], []byte("\n")), '\n')
		l.tlog(lines, "append", l.dir, "--lines")
	}
	start := time.Now()
	l.tlog(nil, "export", l.dir, l.out)
	return time.Since(start)
}

// check has Tessera verify the signed checkpoint, recompute every tile and
// the root hash from the entry bundles, and compare them with the files.
func (l *testLog) check(f fsck.Fetcher) error {
	// A worker stops at its first mismatch, and one changed entry causes one
	// per level. Check would hang if it ran out of workers.
	opts := fsck.Opts{N: 8}
	return fsck.New(origin, l.verifier, f, leafHashes, opts).Check(context.Background())
}

func leafHashes(bundle []byte) ([][]byte, error) {
	var b api.EntryBundle
	if err := b.UnmarshalText(bundle); err != nil {
		return nil, err
	}
	var hashes [][]byte
	for _, e := range b.Entries {
		hashes = append(hashes, rfc6962.DefaultHasher.HashLeaf(e))
	}
	return hashes, nil
}

// checkEntries compares the entries in the bundles with those appended.
func (l *testLog) checkEntries() {
	l.t.Helper()
	size := uint64(len(l.entries))
	var got [][]byte
	for i := uint64(0); i*256 < size; i++ {
		b, err := client.GetEntryBundle(context.Background(), l.fetcher.ReadEntryBundle, i, size)
		if err != nil {
			l.t.Fatal(err)
		}
		got = append(got, b.Entries...)
	}
	if len(got) != len(l.entries) {
		l.t.Fatalf("got %d entries, want %d", len(got), len(l.entries))
	}
	for i := range got {
		if !bytes.Equal(got[i], l.entries[i]) {
			l.t.Fatalf("entry %d differs", i)
		}
	}
}

// oldCheckpoint is a client that still uses an earlier checkpoint.
type oldCheckpoint struct {
	*client.HTTPFetcher
	checkpoint []byte
}

func (o oldCheckpoint) ReadCheckpoint(context.Context) ([]byte, error) {
	return o.checkpoint, nil
}

// TestGrowingLog exports a log again and again as it grows past the limits of
// tiles at levels 0 and 1, and past tile 1000, whose path has two parts.
func TestGrowingLog(t *testing.T) {
	ctx := context.Background()
	l := newLog(t)
	sizes := []int{1, 2, 255, 256, 257, 511, 512, 513, 65535, 65536, 65537, 256257}
	checkpoints := make(map[int][]byte)
	var tracker *client.LogStateTracker
	for _, size := range sizes {
		duration := l.grow(size)
		if err := l.check(l.fetcher); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		l.checkEntries()

		// This client follows the log. It accepts a checkpoint only with a
		// consistency proof, which it builds from tiles.
		var err error
		if tracker == nil {
			latest := client.UnilateralConsensus(l.fetcher.ReadCheckpoint)
			tracker, err = client.NewLogStateTracker(ctx, l.fetcher.ReadTile, nil, l.verifier, origin, latest)
		} else {
			_, _, _, err = tracker.Update(ctx)
		}
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if got := tracker.Latest().Size; got != uint64(size) {
			t.Fatalf("the checkpoint is for size %d, want %d", got, size)
		}
		if checkpoints[size], err = l.fetcher.ReadCheckpoint(ctx); err != nil {
			t.Fatal(err)
		}
		t.Logf("size %d: ok, exported in %v", size, duration.Round(time.Millisecond))
	}

	// Most of the partial tiles that these need have been deleted, and the
	// complete tiles have to do.
	for _, size := range sizes {
		if err := l.check(oldCheckpoint{l.fetcher, checkpoints[size]}); err != nil {
			t.Errorf("checkpoint for size %d after growing to %d: %v", size, len(l.entries), err)
		}
	}
	if _, err := os.Stat(filepath.Join(l.out, "tile/0/000.p")); !os.IsNotExist(err) {
		t.Errorf("tile/0/000.p should have been deleted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(l.out, "tile/0/x001/001.p/1")); err != nil {
		t.Error(err)
	}
}

// TestNegativeControl makes sure that the checks above can fail: they have to
// notice a single changed bit in any kind of file, and a misplaced one.
func TestNegativeControl(t *testing.T) {
	l := newLog(t)
	l.grow(600)
	mustPass := func() {
		t.Helper()
		if err := l.check(l.fetcher); err != nil {
			t.Fatalf("the undamaged export fails: %v", err)
		}
	}
	mustPass()
	for _, file := range []string{
		"checkpoint",
		"tile/0/001",
		"tile/0/002.p/88",
		"tile/1/000.p/2",
		"tile/entries/001",
		"tile/entries/002.p/88",
	} {
		path := filepath.Join(l.out, file)
		good, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// Not in the first two bytes, which are a length in entry bundles.
		bad := bytes.Clone(good)
		bad[len(bad)/2] ^= 1
		if err := os.WriteFile(path, bad, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := l.check(l.fetcher); err == nil {
			t.Errorf("a changed bit in %s was not noticed", file)
		} else {
			t.Logf("%s: %.100s", file, strings.ReplaceAll(err.Error(), "\n", " "))
		}
		if err := os.WriteFile(path, good, 0o644); err != nil {
			t.Fatal(err)
		}
		mustPass()

		if err := os.Rename(path, path+"0"); err != nil {
			t.Fatal(err)
		}
		if err := l.check(l.fetcher); err == nil {
			t.Errorf("a wrong name of %s was not noticed", file)
		}
		if err := os.Rename(path+"0", path); err != nil {
			t.Fatal(err)
		}
		mustPass()
	}
}
