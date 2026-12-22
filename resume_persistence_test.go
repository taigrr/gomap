package gomap

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestResumePersistenceRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.json")
	state := &ResumeState{
		Version:        1,
		StartTime:      time.Date(2026, time.December, 22, 7, 0, 0, 123456789, time.UTC),
		Targets:        []string{"first", "second", "third", "second"},
		CompletedHosts: map[string]bool{"first": true, "second": false},
		Options:        ResumeOptions{ScanType: "connect", FastScan: true, TopPorts: 25, PortSpec: "80,443", Timing: "T3"},
	}
	if err := SaveResume(path, state); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadResume(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded, state) {
		t.Fatalf("round trip = %#v, want %#v", loaded, state)
	}
	if got, want := loaded.RemainingTargets(), []string{"second", "third", "second"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("remaining = %v, want %v", got, want)
	}
	if err := loaded.MarkComplete("second", path); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadResume(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := reloaded.RemainingTargets(), []string{"third"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("remaining after persisted completion = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(reloaded.Options, state.Options) || !reloaded.StartTime.Equal(state.StartTime) {
		t.Fatal("marking complete changed scan options or start time")
	}
}

func TestLoadResumeInvalidFiles(t *testing.T) {
	for _, test := range []struct {
		name, content, message string
	}{
		{"empty", "", "parsing resume file:"},
		{"truncated", `{"version":1`, "parsing resume file:"},
		{"wrong field type", `{"version":"1"}`, "parsing resume file:"},
		{"invalid timestamp", `{"version":1,"startTime":"invalid"}`, "parsing resume file:"},
		{"trailing document", `{"version":1} {}`, "parsing resume file:"},
		{"missing version", `{}`, "unsupported resume file version: 0"},
		{"null", `null`, "unsupported resume file version: 0"},
		{"future version", `{"version":2}`, "unsupported resume file version: 2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "resume.json")
			if err := os.WriteFile(path, []byte(test.content), 0600); err != nil {
				t.Fatal(err)
			}
			state, err := LoadResume(path)
			if err == nil || !strings.Contains(err.Error(), test.message) || state != nil {
				t.Fatalf("LoadResume = (%#v, %v), want nil state and %q", state, err, test.message)
			}
		})
	}
}

func TestResumeFileErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "resume.json")
	if state, err := LoadResume(path); state != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadResume = (%#v, %v), want nil state and not-exist error", state, err)
	}
	state := &ResumeState{Version: 1}
	if err := SaveResume(path, state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SaveResume = %v, want not-exist error", err)
	}
	if err := state.MarkComplete("host", path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("MarkComplete = %v, want not-exist error", err)
	}
}

func TestSaveResumeMarshalFailurePreservesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.json")
	original := []byte(`{"version":1,"targets":["original"]}`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	state := &ResumeState{Version: 1, StartTime: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := SaveResume(path, state); err == nil || !strings.Contains(err.Error(), "marshaling resume state:") {
		t.Fatalf("SaveResume = %v, want marshal error", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("failed save changed file to %q", got)
	}
}
