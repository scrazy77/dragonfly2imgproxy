package dragonfly2imgproxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func newTestMiddleware(t *testing.T, called *string) http.Handler {
	t.Helper()
	next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		*called = req.RequestURI
		rw.WriteHeader(http.StatusOK)
	})
	cfg := CreateConfig()
	cfg.DragonflySecret = testSecret
	cfg.URLPrefix = testURLPrefix
	h, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func b64Jobs(t *testing.T, raw string) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func signedURL(t *testing.T, prefix string, jobs [][]string, ext string) string {
	t.Helper()
	j, err := json.Marshal(jobs)
	if err != nil {
		t.Fatal(err)
	}
	return prefix + "/media/" + base64.RawURLEncoding.EncodeToString(j) + ext + "?sha=" + calculateSHA(testSecret, jobs)
}

// Malformed jobs must be rejected before the HMAC is computed (which indexes into the job),
// i.e. unsigned input must never be able to panic the middleware.
func TestMalformedJobsReturn400WithoutPanic(t *testing.T) {
	for _, raw := range []string{`[]`, `[[]]`, `[["f"]]`, `[["f",""]]`, `[["p"]]`, `[["p","thumb"]]`, `[["f","a.jpg"],[]]`, `{"f":1}`,
		`[["p","thumb","100x100"]]`, `[["f","a.jpg"],["p","convert","-x"]]`,
		`[["f","a.jpg"],["zz","x"]]`, `[["p","thumb","100x100"],["f","a.jpg"]]`} {
		t.Run(raw, func(t *testing.T) {
			called := ""
			h := newTestMiddleware(t, &called)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/media/"+b64Jobs(t, raw)+".jpg?sha=0000000000000000", nil)
			h.ServeHTTP(rec, req) // must not panic
			if rec.Code != http.StatusBadRequest {
				t.Errorf("want 400, got %d", rec.Code)
			}
			if called != "" {
				t.Error("next must not be called")
			}
		})
	}
}

// The plugin used to log the signed message and the correct HMAC before comparing, which let
// anyone with log access forge signatures. Nothing secret may reach the log, on any path.
func TestNoSignatureOrSecretInLogs(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	jobs := [][]string{{"f", "uploads/1/secret.jpg"}, {"p", "thumb", "100x100#"}}
	good := signedURL(t, "", jobs, ".jpg")
	bad := strings.Replace(good, "sha="+calculateSHA(testSecret, jobs), "sha=deadbeefdeadbeef", 1)
	unsupported := signedURL(t, "", [][]string{{"f", "a.jpg"}, {"p", "thumb", "100x100^"}}, ".jpg")

	called := ""
	h := newTestMiddleware(t, &called)
	for _, u := range []string{good, bad, unsupported, "/media/A.jpg?sha=x", "/nope"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, u, nil))
	}

	out := buf.String()
	for _, s := range []string{calculateSHA(testSecret, jobs), testSecret, "uploads/1/secret.jpg"} {
		if strings.Contains(out, s) {
			t.Errorf("log leaked %q:\n%s", s, out)
		}
	}
	if !strings.Contains(out, `"100x100^"`) {
		t.Errorf("unsupported geometry should be logged so the gap is actionable:\n%s", out)
	}
}

// Dragonfly signs the plain concatenation of the job parts, so a reshaped job can carry the sha of
// a real thumbnail URL. Those shapes must be rejected, not served.
func TestSignatureReuseWithReshapedJobs(t *testing.T) {
	signed := [][]string{{"f", "uploads/1/foo.jpg"}, {"p", "thumb", "100x100#"}}
	for name, forged := range map[string][][]string{
		"thumb args merged":          {{"f", "uploads/1/foo.jpg"}, {"p", "thumb100x100#"}},
		"uid split over two fetches": {{"f", "uploads/1/"}, {"f", "oo.jpg"}, {"p", "thumb", "100x100#"}},
	} {
		t.Run(name, func(t *testing.T) {
			if calculateSHA(testSecret, forged) != calculateSHA(testSecret, signed) {
				t.Fatal("setup: forged job must share the signed job's sha")
			}
			called := ""
			h := newTestMiddleware(t, &called)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, signedURL(t, "", forged, ".jpg"), nil))
			if rec.Code != http.StatusBadRequest || called != "" {
				t.Errorf("want 400 and next not called, got %d called=%q", rec.Code, called)
			}
		})
	}
}

func TestSignatureFailures(t *testing.T) {
	jobs := [][]string{{"f", "a.jpg"}}
	good := signedURL(t, "", jobs, ".jpg")
	sha := calculateSHA(testSecret, jobs)
	cases := map[string]string{
		"wrong sha":     strings.Replace(good, "sha="+sha, "sha=0123456789abcdef", 1),
		"prefix of sha": strings.Replace(good, "sha="+sha, "sha="+sha[:8], 1),
		"sha too long":  strings.Replace(good, "sha="+sha, "sha="+sha+"00", 1),
	}
	for name, u := range cases {
		t.Run(name, func(t *testing.T) {
			called := ""
			h := newTestMiddleware(t, &called)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, u, nil))
			if rec.Code != http.StatusForbidden || called != "" {
				t.Errorf("want 403 and next not called, got %d called=%q", rec.Code, called)
			}
		})
	}
}

func TestSignedUnsupportedThumbReturns400(t *testing.T) {
	called := ""
	h := newTestMiddleware(t, &called)
	rec := httptest.NewRecorder()
	u := signedURL(t, "", [][]string{{"f", "a.jpg"}, {"p", "thumb", "100x100^"}}, ".jpg")
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, u, nil))
	if rec.Code != http.StatusBadRequest || called != "" {
		t.Errorf("want 400 and next not called, got %d called=%q", rec.Code, called)
	}
}

func TestURLShapes(t *testing.T) {
	jobs := [][]string{{"f", "public/anim.GIF"}, {"p", "thumb", "150x150#"}}
	want := "/insecure/rs:fill-down:150:150/f:gif/plain/" + testURLPrefix + "public/anim.GIF"
	cases := map[string]string{
		"plain":               signedURL(t, "", jobs, ".gif"),
		"host-prefixed path":  signedURL(t, "//cdn.example.com", jobs, ".gif"),
		"double extension":    signedURL(t, "", jobs, ".gif.gif"),
		"no extension":        signedURL(t, "", jobs, ""),
		"uppercase extension": signedURL(t, "", jobs, ".GIF"),
	}
	for name, u := range cases {
		t.Run(name, func(t *testing.T) {
			called := ""
			h := newTestMiddleware(t, &called)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, u, nil))
			if rec.Code != http.StatusOK || called != want {
				t.Errorf("got %d %q, want 200 %q", rec.Code, called, want)
			}
		})
	}
}
