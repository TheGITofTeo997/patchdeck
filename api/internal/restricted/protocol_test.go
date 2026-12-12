package restricted

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

const currentID = "90fe00faac644715a353da47718e4e41"
const oldID = "538d91c9ece3469991ef6432d5a5f7df"

type backendFixture struct {
	calls    int
	lastID   string
	withLog  bool
	response Response
}

func (b *backendFixture) Start(_ context.Context, _ Verb, id string) (Response, error) {
	b.calls++
	b.lastID = id
	return b.response, nil
}

func (b *backendFixture) Lookup(_ context.Context, id string, withLog bool) (Response, error) {
	b.calls++
	b.lastID, b.withLog = id, withLog
	return b.response, nil
}

func TestDispatchRejectsInvalidInputBeforeBackend(t *testing.T) {
	backend := &backendFixture{}
	for _, tc := range []struct{ command, input string }{
		{"", `{"version":1}`},
		{"scp", `{"version":1}`},
		{"status extra", `{"version":1}`},
		{" scan", `{"version":1}`},
		{"scan", `{"version":2}`},
		{"status", `{"version":1,"version":1}`},
		{"status", `{"version":1,"path":"/tmp/test"}`},
		{"status", `{"Version":1}`},
		{"status", `{"version":1,"run_id":null}`},
		{"status", `{"version":1}{}`},
		{"apply", `{"version":1,"run_id":"../test"}`},
		{"scan", `{"version":1}`},
		{"log", `{"version":1}`},
		{"status", `{"version":1}` + strings.Repeat(" ", MaxRequest)},
	} {
		var output bytes.Buffer
		err := Dispatch(t.Context(), backend, tc.command, strings.NewReader(tc.input), &output)
		if err == nil || output.Len() != 0 || backend.calls != 0 {
			t.Errorf("invalid %q command/request reached operation handling", tc.command)
		}
	}
}

func TestDispatchCorrelatesStatusAndLogs(t *testing.T) {
	backend := &backendFixture{response: Response{Version: Version, RunID: oldID, Action: Apply, State: Succeeded}}
	req := fmt.Sprintf(`{"version":1,"run_id":%q}`, currentID)
	var output bytes.Buffer
	if err := Dispatch(t.Context(), backend, "status", strings.NewReader(req), &output); err == nil || output.Len() != 0 {
		t.Fatal("prior success accepted for newer run")
	}
	if backend.lastID != currentID || backend.withLog {
		t.Fatal("incorrect status lookup")
	}
	backend.response = Response{Version: Version, RunID: currentID, Action: Apply, State: Running, Log: "bounded update log"}
	if err := Dispatch(t.Context(), backend, "log", strings.NewReader(req), &output); err != nil {
		t.Fatal(err)
	}
	got, err := ReadResponse(Log, currentID, &output)
	if err != nil || got != backend.response || !backend.withLog {
		t.Fatalf("log round trip: %+v %v", got, err)
	}
	backend.response.Log = strings.Repeat("x", MaxLog+1)
	if err := Dispatch(t.Context(), backend, "log", strings.NewReader(req), &output); err == nil {
		t.Fatal("oversized log accepted")
	}
}
