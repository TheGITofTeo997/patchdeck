package main

import (
	"bytes"
	"encoding/base64"
	"html"
	"image/png"
	"regexp"
	"strings"
	"testing"

	"github.com/skip2/go-qrcode"
)

func TestTOTPSetupCardContainsUsablePNG(t *testing.T) {
	// The same helper is used during initial setup and when retrying a bad code.
	for _, message := range []string{"", "That code didn't match — try the current one."} {
		data, err := qrcode.Encode("otpauth://totp/Patchdeck:test?secret=JBSWY3DPEHPK3PXP&issuer=Patchdeck", qrcode.Medium, 200)
		if err != nil {
			t.Fatal(err)
		}
		var rendered strings.Builder
		err = nextTmpl.ExecuteTemplate(&rendered, "totpcard", map[string]any{
			"Setup": true, "Secret": "JBSWY3DPEHPK3PXP", "QR": totpQRDataURL(data), "Err": message,
		})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(rendered.String(), "ZgotmplZ") {
			t.Fatal("QR URL was filtered by html/template")
		}
		match := regexp.MustCompile(`src="data:image/png;base64,([A-Za-z0-9+/=]+)"`).FindStringSubmatch(html.UnescapeString(rendered.String()))
		if len(match) != 2 {
			t.Fatal("missing inline PNG in rendered setup card")
		}
		decoded, err := base64.StdEncoding.DecodeString(match[1])
		if err != nil {
			t.Fatal(err)
		}
		image, err := png.Decode(bytes.NewReader(decoded))
		if err != nil {
			t.Fatal(err)
		}
		if image.Bounds().Dx() != 200 || image.Bounds().Dy() != 200 {
			t.Fatal("unexpected QR dimensions")
		}
	}
}
