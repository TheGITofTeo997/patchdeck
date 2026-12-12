package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restricted"
)

var errRestrictedAcknowledgement = errors.New("Restricted SSH acknowledgement unavailable")

type restrictedExchange func(context.Context, models.Host, restricted.Verb, string) (restricted.Response, error)

type restrictedTask struct {
	ID, Ref string
}

// waitRestrictedJob keeps the task lock while the host reports queued or running.
// An unknown or unreachable run retains its reservation for later reconciliation.
func (a *app) waitRestrictedJob(ctx context.Context, host models.Host, action restricted.Verb,
	commitResult func(restricted.Response) error) (restricted.Response, error) {
	return a.waitRestrictedTask(ctx, host, action, restrictedTask{}, commitResult)
}

func (a *app) waitRestrictedTask(ctx context.Context, host models.Host, action restricted.Verb, task restrictedTask,
	commitResult func(restricted.Response) error) (restricted.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	exchange := func(ctx context.Context, target models.Host, verb restricted.Verb, id string) (restricted.Response, error) {
		return a.sshClient.RestrictedExchange(ctx, target, a.secrets, verb, id)
	}
	var recoveryDeadline time.Time
	for {
		response, err := reconcileRestrictedTask(ctx, a.db, host, action, task, exchange, commitResult)
		switch {
		case errors.Is(err, db.ErrRestrictedRunActive) && (response.State == restricted.Queued || response.State == restricted.Running):
			recoveryDeadline = time.Time{}
		case errors.Is(err, errRestrictedAcknowledgement), response.State == restricted.Unknown:
			if recoveryDeadline.IsZero() {
				recoveryDeadline = time.Now().Add(2 * time.Minute)
			} else if time.Now().After(recoveryDeadline) {
				return response, err
			}
		default:
			return response, err
		}
		select {
		case <-ctx.Done():
			return response, ctx.Err()
		case <-ticker.C:
		}
	}
}

// reconcileRestrictedJob persists the request before contacting the worker.
// On reconnect it only queries that request. A caller must persist any terminal
// scan/apply result before allowing the reservation to be released.
func reconcileRestrictedJob(ctx context.Context, conn *sql.DB, host models.Host, action restricted.Verb,
	exchange restrictedExchange, commitResult func(restricted.Response) error) (restricted.Response, error) {
	return reconcileRestrictedTask(ctx, conn, host, action, restrictedTask{}, exchange, commitResult)
}

func reconcileRestrictedTask(ctx context.Context, conn *sql.DB, host models.Host, action restricted.Verb, task restrictedTask,
	exchange restrictedExchange, commitResult func(restricted.Response) error) (restricted.Response, error) {
	if host.SetupMode != models.HostModeRestricted ||
		(action != restricted.Scan && action != restricted.Apply) {
		return restricted.Response{}, db.ErrRestrictedSetupChanged
	}
	run, err := db.GetRestrictedRun(ctx, conn, host.ID)
	verb := restricted.Status
	reserved := true
	if task.Ref != "" {
		id, valid := strings.CutPrefix(task.Ref, db.RestrictedTaskRefPrefix)
		if !valid || id == "" {
			return restricted.Response{}, db.ErrRestrictedSetupChanged
		}
		if errors.Is(err, sql.ErrNoRows) || (err == nil && run.ID != id) {
			// The task can outlive its reservation, for example when PatchDeck
			// restarts after committing the outcome but before marking the task done.
			run, err = db.RestrictedRun{ID: id, Action: action}, nil
			reserved = false
		}
	} else if errors.Is(err, sql.ErrNoRows) {
		if task.ID == "" {
			run, err = db.ReserveRestrictedRun(ctx, conn, host, action)
		} else {
			run, err = db.ReserveRestrictedTaskRun(ctx, conn, host, action, task.ID)
		}
		verb = action
	} else if err == nil && task.ID != "" && run.Action == action {
		err = db.AttachRestrictedTaskRun(ctx, conn, task.ID, host.ID, run.ID)
	}
	if err != nil {
		return restricted.Response{}, err
	}
	if run.Action != action {
		return restricted.Response{}, db.ErrRestrictedRunActive
	}
	response, err := exchange(ctx, host, verb, run.ID)
	if err != nil {
		return restricted.Response{}, fmt.Errorf("Restricted run %s awaits reconciliation: %w: %w", run.ID, errRestrictedAcknowledgement, err)
	}
	if response.Version != restricted.Version || response.RunID != run.ID {
		return restricted.Response{}, restricted.ErrProtocol
	}
	if response.State == restricted.Unknown {
		return response, db.ErrRestrictedRunActive
	}
	if response.Action != action {
		return restricted.Response{}, restricted.ErrProtocol
	}
	switch response.State {
	case restricted.Queued, restricted.Running:
		return response, db.ErrRestrictedRunActive
	case restricted.Succeeded, restricted.Failed, restricted.Interrupted, restricted.Busy:
		if !reserved {
			return response, nil
		}
		if err := commitResult(response); err != nil {
			return response, err
		}
		return response, db.CompleteRestrictedRun(ctx, conn, host.ID, run, response)
	default:
		return restricted.Response{}, restricted.ErrProtocol
	}
}
