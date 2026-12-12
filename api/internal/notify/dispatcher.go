// Package notify delivers Patchdeck notifications to user-configured destinations.
//
// It speaks a subset of the Apprise URL convention NATIVELY in Go (no python/Apprise
// CLI dependency), so the runtime image carries no interpreter. The configured
// destination is still an Apprise-style URL (gotify://, ntfy://, discord://, …) so
// existing configurations keep working; only the delivery engine changed.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SupportedSchemes is the set of URL schemes the native dispatcher can deliver to.
// Surfaced via RuntimeInfo so the settings UI can list them.
var SupportedSchemes = []string{
	"gotify", "gotifys", // Gotify (gotifys = https)
	"ntfy", "ntfys", // ntfy.sh / self-hosted
	"discord",           // Discord webhook
	"tgram", "telegram", // Telegram bot
	"slack",             // Slack incoming webhook
	"pover", "pushover", // Pushover
	"mailto", "mailtos", // Email via SMTP (mailtos = implicit TLS)
	"json", "jsons", "form", "forms", // Generic webhook (json/form body)
}

const defaultTitle = "Patchdeck"

// Dispatcher sends notifications over HTTP(S) and SMTP. It is safe for concurrent use.
type Dispatcher struct {
	client  *http.Client
	timeout time.Duration
}

// RuntimeInfo describes the notification engine for the settings UI. With the native
// engine delivery is always Available (there is no external binary to be missing).
type RuntimeInfo struct {
	Available        bool     `json:"available"`
	Engine           string   `json:"engine"`
	Version          string   `json:"version"`
	SupportedSchemes []string `json:"supported_schemes"`
}

// NewDispatcher returns a dispatcher whose HTTP/SMTP attempts are bounded by timeout.
func NewDispatcher(timeout time.Duration) *Dispatcher {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Dispatcher{client: &http.Client{Timeout: timeout}, timeout: timeout}
}

func (d *Dispatcher) RuntimeInfo() RuntimeInfo {
	return RuntimeInfo{
		Available:        true,
		Engine:           "native",
		Version:          "native",
		SupportedSchemes: SupportedSchemes,
	}
}

// Send delivers the title "Patchdeck" + body to the target URL. An empty target is a
// no-op (notifications simply disabled). The error never includes the raw target URL,
// which may embed tokens or passwords.
func (d *Dispatcher) Send(target, body string) error {
	return d.SendTitled(target, defaultTitle, body)
}

// SendDigest delivers a digest: its summary line as the title, the host list as the body.
// Gotify shows the app's own name ("Patchdeck") above every message, so its title is the bare
// summary; everywhere else the title carries the "Patchdeck: " prefix.
func (d *Dispatcher) SendDigest(target string, dg Digest) error {
	title := dg.Title()
	switch SchemeOf(strings.TrimSpace(target)) {
	case "telegram", "tgram":
		return d.sendTelegramDigest(strings.TrimSpace(target), dg)
	case "gotify", "gotifys":
		title = dg.Summary()
	}
	return d.SendTitled(target, title, dg.Body())
}

// SendTitled is Send with a caller-chosen title.
func (d *Dispatcher) SendTitled(target, title, body string) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	scheme := SchemeOf(target)
	if scheme == "" {
		return errors.New("notification target is missing a scheme (expected e.g. gotify://…)")
	}

	switch scheme {
	case "mailto", "mailtos":
		return d.sendEmail(target, title, body)
	}

	msg, err := buildHTTP(scheme, target, title, body)
	if err != nil {
		return err
	}
	return d.execute(msg)
}

// SchemeOf returns the lowercased URL scheme (the part before the first ':'), or "".
func SchemeOf(target string) string {
	i := strings.Index(target, ":")
	if i <= 0 {
		return ""
	}
	return strings.ToLower(target[:i])
}

// SchemeSupported reports whether the dispatcher can deliver to the given scheme.
func SchemeSupported(scheme string) bool {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	for _, s := range SupportedSchemes {
		if s == scheme {
			return true
		}
	}
	return false
}

// httpMessage is a ready-to-send HTTP request, kept as plain data so the URL→request
// mapping for each scheme can be unit-tested without a network.
type httpMessage struct {
	method      string
	url         string
	contentType string
	header      http.Header
	body        []byte
}

func (d *Dispatcher) execute(m *httpMessage) error {
	ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, m.method, m.url, bytes.NewReader(m.body))
	if err != nil {
		return fmt.Errorf("notification request could not be built: %w", scrub(err))
	}
	if m.contentType != "" {
		req.Header.Set("Content-Type", m.contentType)
	}
	for k, vs := range m.header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("notification delivery failed: %w", scrub(err))
	}
	defer resp.Body.Close()
	response, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if hostOf(m.url) == "api.telegram.org" {
			return fmt.Errorf("notification rejected by api.telegram.org (HTTP %d): %s", resp.StatusCode, telegramErrorHint(resp.StatusCode, response))
		}
		return fmt.Errorf("notification rejected by %s (HTTP %d)", hostOf(m.url), resp.StatusCode)
	}
	return nil
}

// scrub strips the (possibly secret-bearing) URL out of net/http errors so tokens and
// passwords never reach logs or API responses — only the underlying cause survives.
func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return "destination"
}

// telegramErrorHint translates known API failures without echoing the raw body,
// request URL, bot token, chat ID, or message content into logs and the UI.
func telegramErrorHint(status int, response []byte) string {
	var result struct {
		Description string `json:"description"`
	}
	_ = json.Unmarshal(response, &result)
	description := strings.ToLower(strings.TrimSpace(result.Description))
	switch description {
	case "bad request: chat not found":
		return "chat not found; check the chat ID, send /start to the bot for a private chat, or add the bot to the target group/channel"
	case "bad request: message thread not found":
		return "message thread not found; check message_thread_id and the target forum topic"
	case "bad request: message is too long":
		return "message exceeds Telegram's length limit"
	case "bad request: message text is empty":
		return "message text is empty"
	case "bad request: not enough rights to send text messages to the chat", "forbidden: bot is not a member of the channel chat", "forbidden: bot was kicked from the supergroup chat", "forbidden: bot was kicked from the group chat":
		return "the bot cannot send to this chat; check membership and posting permissions"
	case "forbidden: bot was blocked by the user":
		return "the bot is blocked; unblock it and send /start"
	case "bad request: group chat was upgraded to a supergroup chat":
		return "the group was upgraded to a supergroup; update the configured chat ID"
	}
	switch status {
	case http.StatusUnauthorized, http.StatusNotFound:
		return "check the bot token from BotFather"
	case http.StatusForbidden:
		return "check whether the bot is blocked or lacks access to the target chat"
	case http.StatusTooManyRequests:
		return "Telegram rate limit reached; wait before retrying"
	default:
		return "check the chat ID, bot access, and optional message_thread_id; Telegram rejected the request"
	}
}
