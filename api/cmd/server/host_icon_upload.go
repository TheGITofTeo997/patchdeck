package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg"
	"image/png"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"patchdeck/api/internal/auth"
	"patchdeck/api/internal/db"
)

const iconInputLimit = 1 << 20
const iconMaxSide = 1024
const iconSize = 64

type hostIconPanel struct {
	ID, Token, Message string
	HasIcon, Failed    bool
}

func hostIconToken(r *http.Request, id string) string {
	c, ok := auth.ClaimsFromContext(r.Context())
	cookie, err := r.Cookie(sessionCookieName)
	if !ok || c.Role != "admin" || err != nil || cookie.Value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(cookie.Value))
	fmt.Fprintf(mac, "patchdeck.host-icon:%q", id)
	return hex.EncodeToString(mac.Sum(nil))
}

func normalizeHostIcon(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > iconInputLimit {
		return nil, errors.New("Choose an image up to 1 MiB.")
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (format != "png" && format != "jpeg") {
		return nil, errors.New("Choose a valid PNG or JPEG image.")
	}
	if cfg.Width < 1 || cfg.Height < 1 || cfg.Width > iconMaxSide || cfg.Height > iconMaxSide {
		return nil, errors.New("Image dimensions must be at most 1024 × 1024 pixels.")
	}
	src, decoded, err := image.Decode(bytes.NewReader(data))
	if err != nil || decoded != format || src.Bounds().Dx() != cfg.Width || src.Bounds().Dy() != cfg.Height {
		return nil, errors.New("Could not decode this image.")
	}
	b := src.Bounds()
	w, h := cfg.Width, cfg.Height
	if longest := max(w, h); longest > iconSize {
		w, h = max(1, w*iconSize/longest), max(1, h*iconSize/longest)
	}
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		y0, y1 := y*cfg.Height/h, (y+1)*cfg.Height/h
		for x := 0; x < w; x++ {
			x0, x1 := x*cfg.Width/w, (x+1)*cfg.Width/w
			var red, green, blue, alpha uint64
			n := uint64((x1 - x0) * (y1 - y0))
			for sy := y0; sy < y1; sy++ {
				for sx := x0; sx < x1; sx++ {
					r, g, bv, a := src.At(b.Min.X+sx, b.Min.Y+sy).RGBA()
					red += uint64(r)
					green += uint64(g)
					blue += uint64(bv)
					alpha += uint64(a)
				}
			}
			dst.Set(x, y, color.RGBA64{R: uint16(red / n), G: uint16(green / n), B: uint16(blue / n), A: uint16(alpha / n)})
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, dst); err != nil {
		return nil, errors.New("Could not save this icon.")
	}
	return out.Bytes(), nil
}

func (a *app) nextHostIconPNG(w http.ResponseWriter, r *http.Request) {
	data, err := db.CustomHostIcon(a.db, chi.URLParam(r, "id"))
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "Could not read host icon", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(data)
	etag := fmt.Sprintf("%q", hex.EncodeToString(sum[:]))
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write(data)
}

func (a *app) iconForm(w http.ResponseWriter, r *http.Request, p hostIconPanel, message string, failed bool) {
	p.Message, p.Failed = message, failed
	if r.Header.Get("HX-Request") == "true" {
		a.renderNext(w, "host-icon-panel", p)
		return
	}
	if failed {
		http.Error(w, message, http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/hosts/"+p.ID+"/edit#host-icon-panel", http.StatusSeeOther)
}

func (a *app) nextHostIconUpload(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	token := hostIconToken(r, id)
	if token == "" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, iconInputLimit+(64<<10))
	if err := r.ParseMultipartForm(iconInputLimit + (64 << 10)); err != nil {
		http.Error(w, "Invalid upload or image exceeds 1 MiB", http.StatusBadRequest)
		return
	}
	defer r.MultipartForm.RemoveAll()
	if !hmac.Equal([]byte(token), []byte(r.PostForm.Get("icon_token"))) {
		http.Error(w, "Invalid confirmation", http.StatusForbidden)
		return
	}
	host, err := db.GetHost(a.db, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	panel := hostIconPanel{ID: id, Token: token, HasIcon: host.HasCustomIcon}
	f, _, err := r.FormFile("image")
	if err != nil {
		a.iconForm(w, r, panel, "Choose a PNG or JPEG image.", true)
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, iconInputLimit+1))
	if err != nil {
		a.iconForm(w, r, panel, "Could not read this image.", true)
		return
	}
	data, err := normalizeHostIcon(raw)
	if err != nil {
		a.iconForm(w, r, panel, err.Error(), true)
		return
	}
	if err := db.SaveCustomHostIcon(a.db, id, data); err != nil {
		a.iconForm(w, r, panel, "Could not save the icon. Refresh and retry.", true)
		return
	}
	panel.HasIcon = true
	a.iconForm(w, r, panel, "Custom icon saved.", false)
}

func (a *app) nextHostIconRemove(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	token := hostIconToken(r, id)
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if token == "" || r.ParseForm() != nil || !hmac.Equal([]byte(token), []byte(r.PostForm.Get("icon_token"))) {
		http.Error(w, "Invalid confirmation", http.StatusForbidden)
		return
	}
	if err := db.SaveCustomHostIcon(a.db, id, nil); err != nil {
		http.Error(w, "Could not remove icon", http.StatusNotFound)
		return
	}
	a.iconForm(w, r, hostIconPanel{ID: id, Token: token}, "Custom icon removed.", false)
}
