package restricted

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// Store exposes results persisted in a directory writable only by the worker.
// The dispatcher account needs read access to these files, but no write access.
type Store struct {
	Dir string
}

func (s Store) Lookup(_ context.Context, id string, withLog bool) (Response, error) {
	if !validRunID(id) {
		return Response{}, ErrProtocol
	}
	file, err := os.Open(filepath.Join(s.Dir, id+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return Response{Version: Version, RunID: id, State: Unknown}, nil
	}
	if err != nil {
		return Response{}, err
	}
	defer file.Close()
	res, err := ReadResponse(Log, id, file)
	if !withLog {
		res.Log = ""
	}
	return res, err
}

func (s Store) save(res Response) error {
	if err := validateResponse(Log, res.RunID, res); err != nil {
		return err
	}
	temp, err := os.CreateTemp(s.Dir, ".run-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if err := temp.Chmod(0640); err != nil {
		return err
	}
	if err := json.NewEncoder(temp).Encode(res); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp.Name(), filepath.Join(s.Dir, res.RunID+".json")); err != nil {
		return err
	}
	return syncStateDir(s.Dir)
}

// WorkFunc runs the fixed local action and sends bounded output to its log.
type WorkFunc func(context.Context, Verb, io.Writer) (*ScanReport, error)

// Execute is called under the shared worker lock. A retry of a known ID never
// executes it again. A surviving running record is left for interrupted recovery.
func (s Store) Execute(ctx context.Context, verb Verb, id string, work WorkFunc) (Response, error) {
	if !validRunID(id) || (verb != Scan && verb != Apply) {
		return Response{}, ErrProtocol
	}
	previous, err := s.Lookup(ctx, id, true)
	if err != nil {
		return Response{}, err
	}
	if previous.State != Unknown {
		if previous.Action != verb {
			return Response{}, ErrProtocol
		}
		if previous.State == Running {
			previous.State = Interrupted
			return previous, s.save(previous)
		}
		return previous, nil
	}
	res := Response{Version: Version, RunID: id, Action: verb, State: Running}
	if err := s.save(res); err != nil {
		return Response{}, err
	}
	var log boundedLog
	report, err := work(ctx, verb, &log)
	switch {
	case ctx.Err() != nil:
		res.State = Interrupted
	case err != nil || (verb == Scan && (report == nil || !report.valid())):
		res.State = Failed
	default:
		res.State = Succeeded
		if verb == Scan {
			res.Scan = report
		}
	}
	res.Log = log.String()
	return res, s.save(res)
}

type boundedLog struct {
	data []byte
}

func (l *boundedLog) Write(p []byte) (int, error) {
	n := len(p)
	if n >= MaxLog {
		l.data = append(l.data[:0], p[n-MaxLog:]...)
		return n, nil
	}
	if extra := len(l.data) + n - MaxLog; extra > 0 {
		copy(l.data, l.data[extra:])
		l.data = l.data[:len(l.data)-extra]
	}
	l.data = append(l.data, p...)
	return n, nil
}

func (l *boundedLog) String() string {
	// Force a valid UTF-8 byte limit even when truncation cuts through a rune.
	valid := strings.ToValidUTF8(string(l.data), "?")
	if len(valid) <= MaxLog {
		return valid
	}
	start := len(valid) - MaxLog
	for !utf8.RuneStart(valid[start]) {
		start++
	}
	return valid[start:]
}
