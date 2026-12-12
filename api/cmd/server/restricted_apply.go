package main

import (
	"context"
	"fmt"
	"strings"

	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restricted"
)

func (a *app) applyRestricted(ctx context.Context, host models.Host, task restrictedTask, emit func(string)) (restricted.Response, error) {
	response, err := a.waitRestrictedTask(ctx, host, restricted.Apply, task, func(response restricted.Response) error {
		kind := "apply_fail"
		if response.State == restricted.Succeeded {
			kind = "apply_ok"
		}
		return db.RecordActivity(a.db, host.ID, host.Name, kind,
			fmt.Sprintf("Restricted apply %s: %s", response.RunID, response.State))
	})
	if err != nil {
		return response, err
	}
	if response.State != restricted.Busy {
		log, err := a.sshClient.RestrictedExchange(ctx, host, a.secrets, restricted.Log, response.RunID)
		if err == nil && log.Action == restricted.Apply && log.State == response.State {
			for _, line := range strings.Split(strings.TrimSpace(log.Log), "\n") {
				if line != "" {
					emit(line)
				}
			}
		}
	}
	if response.State != restricted.Succeeded {
		return response, fmt.Errorf("Restricted apply ended with status %s", response.State)
	}
	return response, nil
}
