package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

type testServer struct {
	client *http.Client
	cookie *http.Cookie
}

type response struct {
	status int
	header http.Header
	body   []byte
	cookie []*http.Cookie
}

func (s testServer) request(method, path string, values url.Values) response {
	request, err := http.NewRequest(method, "http://127.0.0.1:6070"+path, strings.NewReader(values.Encode()))
	check(err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if s.cookie != nil {
		request.AddCookie(s.cookie)
	}
	res, err := s.client.Do(request)
	check(err)
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	check(err)
	return response{res.StatusCode, res.Header, data, res.Cookies()}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func assert(ok bool, message string) {
	if !ok {
		panic(message)
	}
}

func command(name string, args ...string) []byte {
	data, err := exec.Command(name, args...).Output()
	check(err)
	return data
}

func main() {
	defer func() {
		if v := recover(); v != nil {
			fmt.Fprintln(os.Stderr, v)
			os.Exit(1)
		}
	}()
	s := testServer{client: &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	for i := 0; i < 50; i++ {
		res, err := s.client.Get("http://127.0.0.1:6070/healthz")
		if err == nil {
			res.Body.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	assert(s.request("GET", "/installers/patchdeck-installer.sh", nil).status == 302, "anonymous installer download did not redirect")
	password := make([]byte, 24)
	_, err := rand.Read(password)
	check(err)
	bootstrap := s.request("POST", "/bootstrap", url.Values{"username": {"fixture-admin"}, "password": {hex.EncodeToString(password)}})
	assert(bootstrap.header.Get("HX-Redirect") == "/" && len(bootstrap.cookie) == 1, "bootstrap did not sign in")
	s.cookie = bootstrap.cookie[0]
	standard := s.request("GET", "/add", nil)
	assert(bytes.Contains(standard.body, []byte(`name="sudo_password"`)), "Standard host form lost its sudo field")
	form := s.request("GET", "/add?mode=restricted", nil)
	assert(bytes.Contains(form.body, []byte(`name="setup_mode" value="restricted"`)) && !bytes.Contains(form.body, []byte(`name="sudo_password"`)), "Restricted host form fields are wrong")
	key, err := os.ReadFile("/root/lab-key")
	check(err)
	keyFields := strings.Fields(string(command("ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub")))
	assert(len(keyFields) > 2, "SSH host fingerprint unavailable")
	req := url.Values{"name": {"Ubuntu fixture"}, "address": {"127.0.0.1"}, "port": {"22"}, "setup_mode": {"restricted"}, "auth_type": {"key"},
		"private_key_pem": {string(key)}, "checks_enabled": {"1"}, "host_key_pinned_fingerprint": {keyFields[1]}}
	added := s.request("POST", "/hosts", req)
	host := added.header.Get("HX-Redirect")
	assert(strings.HasPrefix(host, "/hosts/"), "Failed to create a pending Restricted host")
	api := "/api" + host
	detail := s.request("GET", host, nil)
	assert(bytes.Contains(detail.body, []byte("Pending Setup")) && bytes.Contains(detail.body, []byte("Verify connection")), "pending host detail lost verification status")
	assert(s.request("POST", api+"/scan?force=true", nil).status == 409, "forced API scan accepted a pending host")
	assert(s.request("POST", "/tasks", url.Values{"kind": {"apply"}, "host": {strings.TrimPrefix(host, "/hosts/")}}).status == 409, "dashboard accepted Apply on a pending host")
	assert(s.request("POST", host+"/restricted/verify", nil).header.Get("HX-Redirect") == "", "uninstalled host passed verification")
	decl := s.request("GET", host+"/restricted-declaration.json", nil)
	assert(decl.status == 200 && !bytes.Contains(decl.body, []byte("PRIVATE KEY")) && bytes.Contains(decl.body, []byte("ecdsa-sha2-nistp384")), "public declaration is invalid")
	artifact := s.request("GET", "/installers/patchdeck-installer.sh", nil)
	wantArtifact, err := os.ReadFile("/root/installer.sh")
	check(err)
	assert(artifact.status == 200 && bytes.Equal(artifact.body, wantArtifact), "installer download differs from its signed artifact")
	install := exec.Command("sh", "/root/installer.sh", "install-restricted", "--confirm", "127.0.0.1")
	install.Stdin = bytes.NewReader(decl.body)
	if output, err := install.CombinedOutput(); err != nil {
		panic(fmt.Sprintf("Fixture installation failed: %v: %s", err, output))
	}
	verified := s.request("POST", host+"/restricted/verify", nil)
	assert(verified.header.Get("HX-Redirect") == host, "PatchDeck did not activate its verified host: "+string(verified.body))
	assert(bytes.Contains(s.request("GET", "/api/hosts", nil).body, []byte(`"setup_mode":"restricted"`)), "activated host mode not persisted")
	scan := s.request("POST", api+"/scan", nil)
	if scan.status != 200 || !bytes.Contains(scan.body, []byte("patchdeck-lab-upgrade")) {
		plan, _ := exec.Command("apt-get", "--simulate", "--no-remove", "-o", "APT::Get::Upgrade-Allow-New=false", "upgrade").CombinedOutput()
		panic(fmt.Sprintf("Restricted API scan did not see the upgrade: HTTP %d %s\nfixture APT plan: %s", scan.status, scan.body, plan))
	}
	start := s.request("POST", "/tasks", url.Values{"kind": {"apply"}, "host": {strings.TrimPrefix(host, "/hosts/")}})
	assert(start.status == 200, "dashboard did not accept Restricted Apply")
	for i := 0; i < 80; i++ {
		detail := s.request("GET", host, nil)
		// The task refreshes the snapshot after verifying this exact operation.
		if bytes.Contains(detail.body, []byte("Available updates (0)")) {
			assert(strings.TrimSpace(string(command("dpkg-query", "-W", "-f=${Version}", "patchdeck-lab-upgrade"))) == "3", "task did not apply fixture package version 3")
			assert(s.request("DELETE", api, nil).status == 200, "could not release the registered fixture after Apply")
			verifyConversion(s, key, keyFields[1])
			fmt.Println("PatchDeck HTTP fixture passed: authenticated Add Host, pending API/task gates, signed download, Verify connection, Restricted API scan, dashboard Apply and Standard conversion.")
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	panic("Restricted dashboard Apply did not refresh its snapshot")
}

func verifyConversion(s testServer, key []byte, pin string) {
	standardHost := s.request("POST", "/hosts", url.Values{
		"name": {"Standard fixture"}, "address": {"127.0.0.1"}, "port": {"22"}, "ssh_user": {"root"},
		"auth_type": {"password"}, "password": {"synthetic-login-fixture"}, "sudo_password": {"synthetic-sudo-fixture"},
		"tags": {"conversion-tag"}, "checks_enabled": {"1"}, "skip_scheduled_apply": {"1"},
	})
	assert(standardHost.header.Get("HX-Redirect") == "/", "existing Standard form was not preserved")
	listing := s.request("GET", "/api/hosts", nil)
	var matches []struct {
		ID string `json:"id"`
	}
	check(json.Unmarshal(listing.body, &matches))
	assert(len(matches) == 1, "expected one Standard fixture entry")
	host := "/hosts/" + matches[0].ID
	staged := s.request("POST", host+"/restricted/begin", url.Values{
		"conversion_key": {"key"}, "private_key_pem": {string(key)}, "host_key_pinned_fingerprint": {pin},
	})
	assert(staged.header.Get("HX-Redirect") == host, "Standard conversion did not stage: "+string(staged.body))
	listing = s.request("GET", "/api/hosts", nil)
	assert(bytes.Contains(listing.body, []byte(`"setup_mode":"restricted_pending"`)) && bytes.Contains(listing.body, []byte(`"ssh_user":"root"`)), "conversion changed original connection before verification")
	assert(s.request("POST", "/api"+host+"/apply?force=true", nil).status == 409, "forced API Apply accepted a pending conversion")
	assert(s.request("POST", host+"/restricted/verify", nil).header.Get("HX-Redirect") == host, "existing host did not finish conversion")
	listing = s.request("GET", "/api/hosts", nil)
	for _, value := range []string{`"setup_mode":"restricted"`, `"ssh_user":"patchdeck"`, `"auth_type":"key"`, `"skip_scheduled_apply":true`, "conversion-tag"} {
		assert(bytes.Contains(listing.body, []byte(value)), "converted host lost data: "+value)
	}
}
