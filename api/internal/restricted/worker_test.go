package restricted

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestStoreKeepsRunResultsAcrossReconnectAndRetry(t *testing.T) {
	dir := t.TempDir()
	store := Store{Dir: dir}
	calls := 0
	run := func(_ context.Context, action Verb, out io.Writer) (*ScanReport, error) {
		calls++
		if action == Scan {
			_, _ = io.WriteString(out, strings.Repeat("x", MaxLog+100)+"€")
			return &ScanReport{Upgradable: []string{"test"}, HeldBack: []string{}}, nil
		}
		return nil, errors.New("fixture failure")
	}
	first, err := store.Execute(t.Context(), Scan, oldID, run)
	if err != nil || first.State != Succeeded || len(first.Log) != MaxLog || !strings.HasSuffix(first.Log, "€") {
		t.Fatalf("scan result = %+v, %v", first, err)
	}
	second, err := store.Execute(t.Context(), Apply, currentID, run)
	if err != nil || second.State != Failed {
		t.Fatalf("apply result = %+v, %v", second, err)
	}
	reopened := Store{Dir: dir}
	got, err := reopened.Lookup(t.Context(), currentID, false)
	if err != nil || got != second || calls != 2 {
		t.Fatalf("current run = %+v, %v", got, err)
	}
	again, err := reopened.Execute(t.Context(), Scan, oldID, run)
	if err != nil || again.Log != first.Log || again.RunID != first.RunID || again.State != Succeeded || again.Scan == nil || calls != 2 {
		t.Fatal("retry re-executed an existing ID")
	}
	if _, err := reopened.Execute(t.Context(), Apply, oldID, run); err == nil {
		t.Fatal("run ID accepted for the wrong action")
	}
}

func TestStoreReportsInterruptedRunWithoutRerunning(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	initial := Response{Version: Version, RunID: currentID, Action: Apply, State: Running}
	if err := store.save(initial); err != nil {
		t.Fatal(err)
	}
	got, err := store.Execute(t.Context(), Apply, currentID, func(context.Context, Verb, io.Writer) (*ScanReport, error) {
		t.Fatal("an interrupted mutating operation must not be replayed")
		return nil, nil
	})
	if err != nil || got.State != Interrupted {
		t.Fatalf("recovered = %+v, %v", got, err)
	}
	persisted, err := store.Lookup(t.Context(), currentID, false)
	if err != nil || persisted != got {
		t.Fatalf("reopened = %+v, %v", persisted, err)
	}
}
