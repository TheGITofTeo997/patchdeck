// Package restricted defines the wire contract shared by PatchDeck and its host
// helper. An SSH command selects one verb. Typed parameters travel on stdin.
package restricted

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const (
	Version     = 1
	MaxRequest  = 256
	MaxLog      = 8192
	MaxResponse = 128 * 1024
)

type Verb string

const (
	Scan   Verb = "scan"
	Apply  Verb = "apply"
	Status Verb = "status"
	Log    Verb = "log"
)

type State string

const (
	Queued      State = "queued"
	Running     State = "running"
	Succeeded   State = "succeeded"
	Failed      State = "failed"
	Interrupted State = "interrupted"
	Busy        State = "busy"
	Unknown     State = "unknown"
)

var ErrProtocol = errors.New("invalid Restricted protocol message")

type Request struct {
	Version int    `json:"version"`
	RunID   string `json:"run_id,omitempty"`
}

type Response struct {
	Version      int         `json:"version"`
	RunID        string      `json:"run_id,omitempty"`
	Action       Verb        `json:"action,omitempty"`
	State        State       `json:"state,omitempty"`
	Log          string      `json:"log,omitempty"`
	Scan         *ScanReport `json:"scan,omitempty"`
	HelperSHA256 string      `json:"helper_sha256,omitempty"`
}

func validHelperDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validRunID(id string) bool {
	if len(id) != 32 || id != strings.ToLower(id) {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// decodeObject rejects extra fields, duplicate keys, trailing values and oversized
// documents before any backend action can take place.
func decodeObject(r io.Reader, limit int64, dst any) error {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(data)) > limit {
		return ErrProtocol
	}
	keys := json.NewDecoder(bytes.NewReader(data))
	if token, err := keys.Token(); err != nil || token != json.Delim('{') {
		return ErrProtocol
	}
	seen := map[string]bool{}
	for keys.More() {
		token, err := keys.Token()
		if err != nil {
			return ErrProtocol
		}
		key, ok := token.(string)
		if !ok || seen[strings.ToLower(key)] || key != strings.ToLower(key) {
			return ErrProtocol
		}
		seen[key] = true
		var value json.RawMessage
		if err := keys.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) {
			return ErrProtocol
		}
	}
	if _, err := keys.Token(); err != nil {
		return ErrProtocol
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return ErrProtocol
	}
	var extra json.RawMessage
	if err := d.Decode(&extra); err != io.EOF {
		return ErrProtocol
	}
	return nil
}

// ParseRequest does not split, normalize or pass SSH_ORIGINAL_COMMAND to a shell.
func ParseRequest(command string, input io.Reader) (Verb, Request, error) {
	verb := Verb(command)
	switch verb {
	case Scan, Apply, Status, Log:
	default:
		return "", Request{}, ErrProtocol
	}
	var req Request
	if decodeObject(input, MaxRequest, &req) != nil || req.Version != Version {
		return "", Request{}, ErrProtocol
	}
	// Status with no ID probes only compatibility. A run lookup must name a run.
	if !(verb == Status && req.RunID == "") && !validRunID(req.RunID) {
		return "", Request{}, ErrProtocol
	}
	return verb, req, nil
}

// Backend owns serialization and persistence. Lookups must use the exact ID,
// including after reconnect. Start must be idempotent for a previously seen ID.
type Backend interface {
	Start(context.Context, Verb, string) (Response, error)
	Lookup(context.Context, string, bool) (Response, error)
}

type readinessBackend interface {
	Readiness(context.Context) (string, error)
}

// Dispatch is the forced-command boundary. Backend errors stay local to the host.
func Dispatch(ctx context.Context, backend Backend, command string, input io.Reader, output io.Writer) error {
	verb, req, err := ParseRequest(command, input)
	if err != nil {
		return err
	}
	res := Response{Version: Version}
	switch {
	case verb == Status && req.RunID == "":
		if ready, ok := backend.(readinessBackend); ok {
			res.HelperSHA256, err = ready.Readiness(ctx)
		}
	case verb == Scan || verb == Apply:
		res, err = backend.Start(ctx, verb, req.RunID)
	default:
		res, err = backend.Lookup(ctx, req.RunID, verb == Log)
	}
	if err != nil {
		return errors.New("Restricted host operation unavailable")
	}
	if err := validateResponse(verb, req.RunID, res); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(res)
}

// ReadResponse checks run identity rather than accepting a helper's latest result.
func ReadResponse(verb Verb, id string, input io.Reader) (Response, error) {
	var res Response
	if decodeObject(input, MaxResponse, &res) != nil {
		return Response{}, ErrProtocol
	}
	if err := validateResponse(verb, id, res); err != nil {
		return Response{}, err
	}
	return res, nil
}

func validateResponse(verb Verb, id string, res Response) error {
	if res.Version != Version || id != res.RunID || len(res.Log) > MaxLog || (verb != Log && res.Log != "") {
		return ErrProtocol
	}
	if res.Action == Scan && res.State == Succeeded {
		if res.Scan == nil || !res.Scan.valid() {
			return ErrProtocol
		}
	} else if res.Scan != nil {
		return ErrProtocol
	}
	if verb == Status && id == "" && res.Action == "" && res.State == "" && res.Scan == nil {
		if res.HelperSHA256 == "" || validHelperDigest(res.HelperSHA256) {
			return nil
		}
	}
	if res.HelperSHA256 != "" {
		return ErrProtocol
	}
	if !validRunID(id) {
		return ErrProtocol
	}
	switch res.State {
	case Unknown:
		if (verb == Status || verb == Log) && res.Action == "" && res.Log == "" {
			return nil
		}
	case Busy:
		if (verb == Scan || verb == Apply) && res.Action == verb {
			return nil
		}
	case Queued, Running, Succeeded, Failed, Interrupted:
		if (res.Action == Scan || res.Action == Apply) && (verb == res.Action || verb == Status || verb == Log) {
			return nil
		}
	}
	return ErrProtocol
}
