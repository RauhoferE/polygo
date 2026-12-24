package vulndb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// DefaultURL is the official Go vulnerability database.
const DefaultURL = "https://vuln.go.dev"

// ErrNotFound is returned (wrapped) if the database has no such file or entry.
var ErrNotFound = errors.New("not found in vulnerability database")

// Source is a Go vulnerability database.
type Source interface {
	// Modified returns when the database was last changed. It identifies the
	// state of the database a result is based on.
	Modified(ctx context.Context) (time.Time, error)
	// Modules returns the index of all affected modules.
	Modules(ctx context.Context) ([]ModuleVulns, error)
	// Vulns returns the index of all vulnerabilities with their aliases.
	Vulns(ctx context.Context) ([]VulnAliases, error)
	// Entry returns the vulnerability with the given Go ID, e.g. GO-2023-2102.
	// Entries are cached and shared, so callers must not modify them.
	Entry(ctx context.Context, id string) (*Entry, error)
}

// Open returns the database at rawURL, which is either an http(s) URL or the
// file:// URL of a snapshot directory with the same layout. It does not access
// the database yet.
func Open(rawURL string) (Source, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("vulndb: %w", err)
	}
	switch {
	case (u.Scheme == "http" || u.Scheme == "https") && u.Host != "":
		return newHTTPSource(rawURL), nil
	case u.Scheme == "file" && (u.Host == "" || u.Host == "localhost") && filepath.IsAbs(u.Path):
		return newDirSource(u.Path), nil
	}
	return nil, fmt.Errorf("vulndb: invalid location %q, want https://host or file:///absolute/path", rawURL)
}

// source implements Source on top of a function that reads a file of the
// database, so that all backends decode and validate in the same way.
type source struct {
	// read returns the content of a file such as "index/db.json". If it does
	// not exist, the error wraps ErrNotFound.
	read func(ctx context.Context, name string) ([]byte, error)

	mu      sync.Mutex
	entries map[string]*Entry // cache
}

func newSource(read func(ctx context.Context, name string) ([]byte, error)) *source {
	return &source{read: read, entries: map[string]*Entry{}}
}

func newDirSource(dir string) Source {
	return newSource(func(_ context.Context, name string) ([]byte, error) {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return data, err
	})
}

func newHTTPSource(baseURL string) Source {
	baseURL = strings.TrimRight(baseURL, "/")
	client := &http.Client{Timeout: 30 * time.Second}
	return newSource(func(ctx context.Context, name string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/"+name, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK:
			return io.ReadAll(resp.Body)
		case http.StatusNotFound:
			return nil, fmt.Errorf("%w: %s", ErrNotFound, req.URL)
		}
		return nil, fmt.Errorf("GET %s: %s", req.URL, resp.Status)
	})
}

func (s *source) Modified(ctx context.Context) (time.Time, error) {
	var db struct {
		Modified time.Time `json:"modified"`
	}
	if err := s.decode(ctx, "index/db.json", &db); err != nil {
		return time.Time{}, err
	}
	if db.Modified.IsZero() {
		return time.Time{}, errors.New("vulndb: index/db.json has no modified time")
	}
	return db.Modified, nil
}

func (s *source) Modules(ctx context.Context) ([]ModuleVulns, error) {
	var mods []ModuleVulns
	err := s.decode(ctx, "index/modules.json", &mods)
	return mods, err
}

func (s *source) Vulns(ctx context.Context) ([]VulnAliases, error) {
	var vulns []VulnAliases
	err := s.decode(ctx, "index/vulns.json", &vulns)
	return vulns, err
}

var goID = regexp.MustCompile(`^GO-\d{4}-\d{4,}$`)

func (s *source) Entry(ctx context.Context, id string) (*Entry, error) {
	// The ID becomes part of a path and can come from a scanner report.
	if !goID.MatchString(id) {
		return nil, fmt.Errorf("vulndb: %q is not a Go vulnerability ID", id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.entries[id]; e != nil {
		return e, nil
	}
	var e Entry
	if err := s.decode(ctx, "ID/"+id+".json", &e); err != nil {
		return nil, err
	}
	if e.ID != id {
		return nil, fmt.Errorf("vulndb: ID/%s.json contains entry %q", id, e.ID)
	}
	s.entries[id] = &e
	return &e, nil
}

func (s *source) decode(ctx context.Context, name string, v any) error {
	data, err := s.read(ctx, name)
	if err != nil {
		return fmt.Errorf("vulndb: %w", err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("vulndb: decode %s: %w", name, err)
	}
	return nil
}
