package notify

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTelegramChatAndThread(t *testing.T) {
	for _, tc := range []struct {
		target string
		chat   string
		thread float64
	}{
		{"tgram://123:token/-1001234567890", "-1001234567890", 0},
		{"telegram://123:token/987654?message_thread_id=42", "987654", 42},
		{"tgram://123:token/%40mychannel?message_thread_id=7", "@mychannel", 7},
		{"tgram://123:token/987654?format=text", "987654", 0},
	} {
		m, err := buildTelegram(tc.target, "PatchDeck", "hello")
		if err != nil {
			t.Fatal(err)
		}
		fields := jsonFields(t, m)
		if fields["chat_id"] != tc.chat {
			t.Errorf("chat_id = %v, want %s", fields["chat_id"], tc.chat)
		}
		if tc.thread != 0 && fields["message_thread_id"] != tc.thread {
			t.Errorf("thread = %v, want %v", fields["message_thread_id"], tc.thread)
		}
		if tc.thread == 0 && fields["message_thread_id"] != nil {
			t.Error("unexpected thread")
		}
	}
}

func TestTelegramInvalidParametersDoNotLeakToken(t *testing.T) {
	for _, suffix := range []string{"/987?message_thread_id=abc", "/987?message_thread_id=-1", "/987?bad=%ZZ", "/bad%20chat"} {
		_, err := buildTelegram("tgram://123:SECRET_TOKEN"+suffix, "PatchDeck", "hello")
		if err == nil {
			t.Fatalf("expected validation failure for %s", suffix)
		}
		if strings.Contains(err.Error(), "SECRET_TOKEN") {
			t.Fatal("token leaked")
		}
	}
}

func TestTelegramMessageLength(t *testing.T) {
	m, err := buildTelegram("tgram://123:token/987", "PatchDeck", strings.Repeat("界", 5000))
	if err != nil {
		t.Fatal(err)
	}
	text := jsonFields(t, m)["text"].(string)
	if !utf8.ValidString(text) || utf8.RuneCountInString(text) > 4096 {
		t.Fatal("Telegram text exceeds limit or corrupts Unicode")
	}
}

type telegramTestTransport func(*http.Request) (*http.Response, error)

func (f telegramTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTelegramRejectionDiagnostics(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"ok":false,"description":"Bad Request: chat not found"}`, "send /start"},
		{`{"ok":false,"description":"Bad Request: message thread not found"}`, "check message_thread_id"},
		{`{"ok":false,"description":"SECRET_TOKEN and private message"}`, "Telegram rejected the request"},
		{`invalid JSON SECRET_TOKEN`, "Telegram rejected the request"},
	} {
		d := NewDispatcher(0)
		d.client.Transport = telegramTestTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 400, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})
		err := d.Send("tgram://123:SECRET_TOKEN/987654", "private message")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("want %q, got %v", tc.want, err)
		}
		for _, secret := range []string{"SECRET_TOKEN", "987654", "private message"} {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error leaks %s", secret)
			}
		}
	}
}
