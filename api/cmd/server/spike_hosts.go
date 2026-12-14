package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restricted"
)

// spike_hosts.go — /next host management (add / edit / delete) plus host-key
// accept/deny for TOFU/pinned mismatches. Native HTML forms (not JSON) parsed into the
// same hostUpsertRequest the JSON API uses, so all validation/encryption is shared.

// hostFormView carries the values a host add/edit form renders. Secrets are never
// prefilled (write-only): a blank secret on edit keeps the stored one.
type hostFormView struct {
	CustomIcon                                         hostIconPanel
	Mode                                               string // "new" | "edit"
	ID, Name, Address                                  string
	Port                                               int
	SSHUser, AuthType, HostKeyTrustMode, HostKeyPinned string
	SkipScheduledApply                                 bool   // opted out of scheduled applies (v2.13.0)
	Tags                                               string // comma-separated, for the input
	ChecksEnabled                                      bool
	Err                                                string
	// Edit only: which secrets are stored (each gets a "clear on save" checkbox).
	HasPassword, HasKey, HasSudo bool
	// Patchdeck's own public key, shown under the "Patchdeck key" auth option.
	AppKeyPub, AppKeyFP string
	InstallerAvailable  bool
	RestrictedSelected  bool
	RestrictedEdit      bool
}

// withStored marks which secrets a host has stored, for the form's clear checkboxes.
func withStored(v hostFormView, stored map[string]string) hostFormView {
	v.HasPassword = stored["password"] != ""
	v.HasKey = stored["private_key_pem"] != ""
	v.HasSudo = stored["sudo_password"] != ""
	return v
}

// splitTags parses a comma-separated tag string into a trimmed, de-duplicated list.
func splitTags(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range strings.Split(s, ",") {
		t = strings.TrimSpace(t)
		if t != "" && !seen[strings.ToLower(t)] {
			seen[strings.ToLower(t)] = true
			out = append(out, t)
		}
	}
	return out
}

func (a *app) renderHostForm(w http.ResponseWriter, v hostFormView) {
	v.InstallerAvailable = a.hostInstaller != nil
	if a.appKeys != nil {
		k := a.appKeys.Current()
		v.AppKeyPub, v.AppKeyFP = k.AuthorizedKey, k.Fingerprint
	}
	a.renderNext(w, "hostform.html", v)
}

// formHostReq builds a hostUpsertRequest from a posted HTML form.
func formHostReq(r *http.Request) hostUpsertRequest {
	port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	return hostUpsertRequest{
		Name:              r.FormValue("name"),
		Address:           r.FormValue("address"),
		Port:              port,
		SSHUser:           r.FormValue("ssh_user"),
		AuthType:          r.FormValue("auth_type"),
		Password:          r.FormValue("password"),
		PrivateKeyPEM:     r.FormValue("private_key_pem"),
		Passphrase:        r.FormValue("passphrase"),
		SudoPassword:      r.FormValue("sudo_password"),
		ClearPassword:     r.FormValue("clear_password") != "",
		ClearPrivateKey:   r.FormValue("clear_private_key") != "",
		ClearSudoPassword: r.FormValue("clear_sudo_password") != "",
		HostKeyTrustMode:  r.FormValue("host_key_trust_mode"),
		HostKeyPinned:     r.FormValue("host_key_pinned_fingerprint"),
		Tags:              splitTags(r.FormValue("tags")),
	}
}

// formViewFromReq rebuilds the form view from a submitted request so a validation error
// re-renders with the operator's typed values intact (secrets excluded).
func formViewFromReq(mode, id string, req hostUpsertRequest, checks, skip bool, errMsg string) hostFormView {
	return hostFormView{
		Mode: mode, ID: id,
		Name: req.Name, Address: req.Address, Port: req.Port, SSHUser: req.SSHUser,
		AuthType: req.AuthType, HostKeyTrustMode: req.HostKeyTrustMode, HostKeyPinned: req.HostKeyPinned,
		Tags: strings.Join(req.Tags, ", "), ChecksEnabled: checks, SkipScheduledApply: skip, Err: errMsg,
	}
}

func formChecks(r *http.Request) bool { return r.FormValue("checks_enabled") != "" }
func formSkip(r *http.Request) bool   { return r.FormValue("skip_scheduled_apply") != "" }

// nextHostNew renders a blank add-host form.
func (a *app) nextHostNew(w http.ResponseWriter, r *http.Request) {
	if a.hostInstaller != nil && r.URL.Query().Get("mode") == "restricted" {
		a.renderHostForm(w, hostFormView{Mode: "new", RestrictedSelected: true, Port: 22,
			SSHUser: "patchdeck", AuthType: "key", ChecksEnabled: true})
		return
	}
	a.renderHostForm(w, hostFormView{
		Mode: "new", Port: 22, AuthType: "key", HostKeyTrustMode: "tofu",
		ChecksEnabled: true,
	})
}

// nextHostCreate validates + persists a new host, then HX-redirects to the dashboard.
func (a *app) nextHostCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	requestedMode := r.PostForm.Get("setup_mode")
	if requestedMode == "restricted" {
		a.createPendingRestrictedHost(w, r)
		return
	}
	if requestedMode != "" && requestedMode != models.HostModeStandard {
		http.Error(w, "Unknown host setup mode", http.StatusBadRequest)
		return
	}
	req := formHostReq(r)
	checks, skip := formChecks(r), formSkip(r)
	normalizeHostRequest(&req)
	if msg := validateHostRequest(req); msg != "" {
		a.renderHostForm(w, formViewFromReq("new", "", req, checks, skip, msg))
		return
	}
	scrubForAuth(&req)
	enc, err := encryptHostSecrets(a.secrets, req)
	if err != nil {
		a.renderHostForm(w, formViewFromReq("new", "", req, checks, skip, "Failed to encrypt host credentials."))
		return
	}
	h := models.Host{Name: req.Name, Address: req.Address, Port: req.Port, SSHUser: req.SSHUser, AuthType: req.AuthType, SecretCipher: enc, ChecksEnabled: true, AutoUpdatePolicy: "manual", SkipScheduledApply: skip, HostKeyRequired: true, HostKeyTrustMode: req.HostKeyTrustMode, HostKeyPinned: req.HostKeyPinned}
	hostID, err := db.CreateHost(a.db, h)
	if err != nil {
		msg := "Failed to save host."
		if errors.Is(err, db.ErrHostExists) {
			msg = "A host with the same address, port and SSH user already exists."
		}
		a.renderHostForm(w, formViewFromReq("new", "", req, checks, skip, msg))
		return
	}
	_ = db.UpdateHostOperationalControls(a.db, hostID, checks, "manual", skip) // (the opt-out is already in the INSERT)
	_ = db.UpdateHostTags(a.db, hostID, req.Tags)
	// New hosts require an explicit first-connection approval: store them "pinned" with no
	// fingerprint so the first connection captures the key as pending (blocked) for review,
	// rather than silently trusting it. Approving sets the pinned fingerprint.
	_ = db.UpdateHostKeyPolicy(a.db, hostID, true, "pinned", "")
	_ = db.RecordActivity(a.db, hostID, req.Name, "host_added", fmt.Sprintf("Host %s added (%s@%s:%d)", req.Name, req.SSHUser, req.Address, req.Port))
	w.Header().Set("HX-Redirect", "/")
	w.WriteHeader(http.StatusOK)
}

func (a *app) createPendingRestrictedHost(w http.ResponseWriter, r *http.Request) {
	if a.hostInstaller == nil {
		http.Error(w, "Restricted setup is unavailable", http.StatusConflict)
		return
	}
	req := formHostReq(r)
	req.SSHUser = "patchdeck"
	// The shared validator accepts an empty fingerprint under TOFU only. The
	// persisted host below is explicitly PINNED with no key, never TOFU.
	req.HostKeyTrustMode, req.HostKeyPinned = "tofu", ""
	normalizeHostRequest(&req)
	checks, skip := formChecks(r), formSkip(r)
	showError := func(message string) {
		view := formViewFromReq("new", "", req, checks, skip, message)
		view.RestrictedSelected = true
		if req.AuthType != "key" && req.AuthType != models.AuthAppKey {
			view.AuthType = "key"
		}
		a.renderHostForm(w, view)
	}
	if (req.AuthType != "key" && req.AuthType != models.AuthAppKey) || req.Password != "" || req.SudoPassword != "" {
		showError("Restricted requires an SSH key. Remove any login or sudo password.")
		return
	}
	if msg := validateHostRequest(req); msg != "" {
		showError(msg)
		return
	}
	if _, err := a.restrictedPublicKey(req.AuthType, req.PrivateKeyPEM, req.Passphrase); err != nil {
		showError(err.Error())
		return
	}
	scrubForAuth(&req)
	keyCredentials, _ := json.Marshal(restricted.SSHKeyCredentials{PrivateKeyPEM: req.PrivateKeyPEM, Passphrase: req.Passphrase})
	enc, err := a.secrets.Encrypt(keyCredentials)
	if err != nil {
		showError("Failed to encrypt host credentials.")
		return
	}
	h := models.Host{Name: req.Name, Address: req.Address, Port: req.Port, SSHUser: req.SSHUser,
		AuthType: req.AuthType, SecretCipher: enc, SetupMode: models.HostModeRestrictedPending,
		ChecksEnabled: checks, AutoUpdatePolicy: "manual", SkipScheduledApply: skip,
		HostKeyRequired: true, HostKeyTrustMode: "pinned"}
	id, err := db.CreateHost(a.db, h)
	if err != nil {
		msg := "Failed to create pending host."
		if errors.Is(err, db.ErrHostExists) {
			msg = "A host with the same address, port and SSH user already exists."
		}
		showError(msg)
		return
	}
	_ = db.UpdateHostOperationalControls(a.db, id, checks, "manual", skip)
	_ = db.UpdateHostTags(a.db, id, req.Tags)
	_ = db.RecordActivity(a.db, id, req.Name, "host_added", "Host added with Restricted setup pending")
	h.ID = id
	a.captureRestrictedHostKey(r.Context(), h)
	w.Header().Set("HX-Redirect", "/hosts/"+id)
	w.WriteHeader(http.StatusOK)
}

func validRestrictedFingerprint(fingerprint string) bool {
	encoded, found := strings.CutPrefix(fingerprint, "SHA256:")
	digest, err := base64.RawStdEncoding.Strict().DecodeString(encoded)
	return found && err == nil && len(digest) == 32 && base64.RawStdEncoding.EncodeToString(digest) == encoded
}

// nextHostEdit renders an edit form prefilled from the stored host (secrets excluded).
func (a *app) nextHostEdit(w http.ResponseWriter, r *http.Request) {
	host, err := db.GetHost(a.db, chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "host not found", http.StatusNotFound)
		return
	}
	iconPanel := hostIconPanel{ID: host.ID, HasIcon: host.HasCustomIcon, Token: hostIconToken(r, host.ID)}
	if !host.AllowsStandardSSH() {
		v := restrictedEditView(host)
		v.CustomIcon = iconPanel
		a.renderHostForm(w, v)
		return
	}
	mode := strings.TrimSpace(host.HostKeyTrustMode)
	if mode == "" {
		mode = "tofu"
	}
	stored, _ := decodeHostSecrets(a.secrets, host.SecretCipher)
	a.renderHostForm(w, withStored(hostFormView{
		Mode: "edit", ID: host.ID, Name: host.Name, Address: host.Address, Port: host.Port, CustomIcon: iconPanel,
		SSHUser: host.SSHUser, AuthType: host.AuthType, HostKeyTrustMode: mode, HostKeyPinned: host.HostKeyPinned,
		Tags: strings.Join(host.Tags, ", "), ChecksEnabled: host.ChecksEnabled, SkipScheduledApply: host.SkipScheduledApply,
	}, stored))
}

func restrictedEditView(host models.Host) hostFormView {
	return hostFormView{Mode: "edit", RestrictedEdit: true, ID: host.ID, Name: host.Name,
		Tags: strings.Join(host.Tags, ", "), ChecksEnabled: host.ChecksEnabled, SkipScheduledApply: host.SkipScheduledApply}
}

// nextHostUpdate mirrors the JSON updateHost: blank secrets keep the stored ones, then
// persists core fields + host-key policy + operational controls, and HX-redirects to detail.
func (a *app) nextHostUpdate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, err := db.GetHost(a.db, id)
	if err != nil {
		http.Error(w, "host not found", http.StatusNotFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if !existing.AllowsStandardSSH() {
		view := restrictedEditView(existing)
		view.CustomIcon = hostIconPanel{ID: id, HasIcon: existing.HasCustomIcon, Token: hostIconToken(r, id)}
		name := strings.TrimSpace(r.PostForm.Get("name"))
		tags, checks, skip := splitTags(r.PostForm.Get("tags")), formChecks(r), formSkip(r)
		if name == "" {
			view.Err = "Enter a host name."
		} else if err := db.UpdateRestrictedHostMetadata(a.db, id, name, tags, checks, skip); err != nil {
			view.Err = "The host configuration changed. Refresh and try again."
		}
		if view.Err != "" {
			a.renderHostForm(w, view)
			return
		}
		w.Header().Set("HX-Redirect", "/hosts/"+id)
		return
	}
	req := formHostReq(r)
	checks, skip := formChecks(r), formSkip(r)
	editView := func(message string) hostFormView {
		v := formViewFromReq("edit", id, req, checks, skip, message)
		v.CustomIcon = hostIconPanel{ID: id, HasIcon: existing.HasCustomIcon, Token: hostIconToken(r, id)}
		return v
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Address = strings.TrimSpace(req.Address)
	req.SSHUser = strings.TrimSpace(req.SSHUser)
	req.AuthType = strings.TrimSpace(req.AuthType)
	req.Password = strings.TrimSpace(req.Password)
	req.PrivateKeyPEM = strings.TrimSpace(req.PrivateKeyPEM)
	req.Passphrase = strings.TrimSpace(req.Passphrase)
	req.SudoPassword = strings.TrimSpace(req.SudoPassword)
	req.HostKeyTrustMode = strings.ToLower(strings.TrimSpace(req.HostKeyTrustMode))
	req.HostKeyPinned = strings.TrimSpace(req.HostKeyPinned)
	if req.Name == "" {
		req.Name = existing.Name
	}
	if req.Address == "" {
		req.Address = existing.Address
	}
	if req.Port == 0 {
		req.Port = existing.Port
	}
	if req.SSHUser == "" {
		req.SSHUser = existing.SSHUser
	}
	if req.AuthType == "" {
		req.AuthType = existing.AuthType
	}
	stored, err := decodeHostSecrets(a.secrets, existing.SecretCipher)
	if err != nil {
		a.renderHostForm(w, editView("Failed to read existing host credentials."))
		return
	}
	removed := mergeHostSecrets(&req, stored)
	// Host-key policy isn't edited here — it's owned by the approval workflow. Use dummy
	// valid values so shared validation passes; the stored policy is left untouched.
	req.HostKeyTrustMode = "tofu"
	req.HostKeyPinned = ""
	if msg := validateHostRequest(req); msg != "" {
		a.renderHostForm(w, withStored(editView(msg), stored))
		return
	}
	enc, err := encryptHostSecrets(a.secrets, req)
	if err != nil {
		a.renderHostForm(w, editView("Failed to encrypt host credentials."))
		return
	}
	updated := models.Host{ID: id, Name: req.Name, Address: req.Address, Port: req.Port, SSHUser: req.SSHUser, AuthType: req.AuthType, SecretCipher: enc}
	if err := db.UpdateHost(a.db, updated); err != nil {
		msg := "Failed to update host."
		if errors.Is(err, db.ErrHostExists) {
			msg = "A host with the same address, port and SSH user already exists."
		}
		a.renderHostForm(w, editView(msg))
		return
	}
	if err := db.UpdateHostOperationalControls(a.db, id, checks, existing.AutoUpdatePolicy, skip); err != nil {
		a.renderHostForm(w, formViewFromReq("edit", id, req, checks, skip, "Failed to save the host's settings (checks / skip scheduled applies)."))
		return
	}
	_ = db.UpdateHostTags(a.db, id, req.Tags)
	summary := fmt.Sprintf("Host %s updated", req.Name)
	if len(removed) > 0 {
		summary += " (removed stored " + strings.Join(removed, ", ") + ")"
	}
	_ = db.RecordActivity(a.db, id, req.Name, "host_updated", summary)
	w.Header().Set("HX-Redirect", "/hosts/"+id)
	w.WriteHeader(http.StatusOK)
}

// nextHostDeleteConfirm renders the delete confirm step.
func (a *app) nextHostDeleteConfirm(w http.ResponseWriter, r *http.Request) {
	host, err := db.GetHost(a.db, chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "host not found", http.StatusNotFound)
		return
	}
	a.renderNext(w, "deleteconfirm", map[string]any{"ID": host.ID, "Name": host.Name, "Restricted": host.SetupMode == models.HostModeRestricted})
}

// nextHostDelete removes a host and HX-redirects to the dashboard.
func (a *app) nextHostDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	host, _ := db.GetHost(a.db, id)
	if err := db.DeleteHost(a.db, id); err != nil {
		http.Error(w, "failed to delete host", http.StatusInternalServerError)
		return
	}
	_ = db.RecordActivity(a.db, id, host.Name, "host_deleted", fmt.Sprintf("Host %s deleted", host.Name))
	w.Header().Set("HX-Redirect", "/")
	w.WriteHeader(http.StatusOK)
}

// nextHostNotifPrefs saves the per-host notification overrides and re-renders the section.
func (a *app) nextHostNotifPrefs(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := db.GetHost(a.db, id); err != nil {
		http.Error(w, "host not found", http.StatusNotFound)
		return
	}
	_ = r.ParseForm()
	prefs := models.HostNotificationPrefs{
		UpdatesAvailable: r.FormValue("updates_available") != "",
		AutoApplySuccess: r.FormValue("auto_apply_success") != "",
		AutoApplyFailure: r.FormValue("auto_apply_failure") != "",
		ScanFailure:      r.FormValue("scan_failure") != "",
	}
	flash := "Saved."
	if err := db.UpsertHostNotificationPrefs(a.db, id, prefs); err != nil {
		flash = "Failed to save."
	}
	a.renderNext(w, "hostnotif", map[string]any{"ID": id, "P": prefs, "Flash": flash})
}

// nextHostVerify makes a connection to capture the host's SSH key for review. For an
// approval-required (pinned, no-fingerprint) host this records the presented key as pending
// (the connection is intentionally blocked by the host-key check); the operator then approves
// it, which pins that fingerprint. Reused for re-checking after a key rotation.
func (a *app) nextHostVerify(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	h, err := db.GetHost(a.db, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if h.SetupMode == models.HostModeRestrictedPending {
		a.captureRestrictedHostKey(r.Context(), h)
	} else {
		checker := a.sshClient.WithTimeouts(a.cfg.ConnectivityTimeout, a.cfg.ConnectivityTimeout)
		_ = a.probeConnectivity(checker, id) // side effect: captures pending key (or verifies)
	}
	w.Header().Set("HX-Redirect", "/hosts/"+id)
	w.WriteHeader(http.StatusOK)
}

// nextHostKeyAccept trusts the pending (rotated) host-key fingerprint, then refreshes detail.
func (a *app) nextHostKeyAccept(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	host, err := db.GetHost(a.db, id)
	if err != nil {
		http.Error(w, "host not found", http.StatusNotFound)
		return
	}
	if pending := strings.TrimSpace(host.HostKeyPending); pending != "" {
		if host.SetupMode == models.HostModeRestrictedPending && r.PostFormValue("fingerprint") != pending {
			http.Error(w, "The presented fingerprint changed. Refresh and review it again.", http.StatusConflict)
			return
		}
		if err := db.AcceptObservedHostKeyFingerprint(a.db, id, pending); err == nil {
			_ = db.RecordHostKeyAudit(a.db, id, "host_key_rotation_accepted", host.HostKeyTrusted, pending, "operator accepted new host key fingerprint (web UI)")
		}
	}
	w.Header().Set("HX-Redirect", "/hosts/"+id)
	w.WriteHeader(http.StatusOK)
}

// nextHostKeyDeny clears the pending fingerprint (keeps the trusted one), then refreshes detail.
func (a *app) nextHostKeyDeny(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	host, err := db.GetHost(a.db, id)
	if err != nil {
		http.Error(w, "host not found", http.StatusNotFound)
		return
	}
	if pending := strings.TrimSpace(host.HostKeyPending); pending != "" {
		if err := db.ClearHostKeyPendingFingerprint(a.db, id); err == nil {
			_ = db.RecordHostKeyAudit(a.db, id, "host_key_mismatch_denied", host.HostKeyTrusted, pending, "operator denied new host key fingerprint (web UI)")
		}
	}
	w.Header().Set("HX-Redirect", "/hosts/"+id)
	w.WriteHeader(http.StatusOK)
}
