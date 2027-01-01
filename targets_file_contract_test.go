package gomap

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestTargetFileLoaderContracts(t *testing.T) {
	loaders := map[string]func(string) ([]string, error){
		"targets":  LoadTargetsFromFile,
		"excludes": LoadExcludesFromFile,
	}
	for name, load := range loaders {
		t.Run(name, func(t *testing.T) {
			t.Run("records", func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "records.txt")
				content := " \t# indented comment\r\n\r\n 192.0.2.1 \t\r\nexample.invalid\r\n192.0.2.1\r\n\t2001:db8::1\t"
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				got, err := load(path)
				want := []string{"192.0.2.1", "example.invalid", "192.0.2.1", "2001:db8::1"}
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("load() = %q, %v; want %q, nil", got, err, want)
				}
			})
			t.Run("missing file", func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "missing.txt")
				got, err := load(path)
				var pathErr *os.PathError
				if got != nil || !errors.Is(err, os.ErrNotExist) || !errors.As(err, &pathErr) {
					t.Fatalf("load() = %q, %v; want nil and wrapped missing-file error", got, err)
				}
				if pathErr.Path != path || !strings.HasPrefix(err.Error(), "opening target file: ") {
					t.Fatalf("missing error context: %v", err)
				}
			})
			t.Run("oversized record discards partial results", func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "oversized.txt")
				content := "192.0.2.1\n" + strings.Repeat("x", bufio.MaxScanTokenSize+1) + "\n192.0.2.2\n"
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				got, err := load(path)
				if got != nil || !errors.Is(err, bufio.ErrTooLong) {
					t.Fatalf("load() = %q, %v; want nil and wrapped scanner error", got, err)
				}
				if !strings.HasPrefix(err.Error(), "reading target file: ") {
					t.Fatalf("missing read error context: %v", err)
				}
			})
		})
	}
}
