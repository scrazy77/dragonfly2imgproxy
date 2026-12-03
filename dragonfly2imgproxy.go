// Package dragonfly2imgproxy is a plugin to convert dragonfly url to imgproxy
package dragonfly2imgproxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

// 正規表示式應該在全域或初始化時編譯一次，避免在每次請求中重複編譯。
var (
	// 用於解析 Dragonfly URL 中的 Base64 字串，e.g. /media/BASE64STRING.jpg
	// 不錨定開頭：CDN 偶爾會帶 //cdn.example.com/media/... 這種 host 前綴的路徑。
	urlRegex = regexp.MustCompile(`/media/([A-Za-z0-9_-]+)(?:\.[A-Za-z0-9]+)*$`)
	// 用於解析 Dragonfly 的 'thumb' 參數，e.g. 400x300#
	thumbRegex = regexp.MustCompile(`^(\d+)x(|\d+)(|>|#)$`)
)

// shaLength is the number of hex characters of the HMAC that Dragonfly puts in ?sha=.
const shaLength = 16

// Config configures the middleware.
type Config struct {
	DragonflySecret string `json:"dragonflySecret" yaml:"dragonflySecret" toml:"dragonflySecret"`
	URLPrefix       string `json:"urlPrefix" yaml:"urlPrefix" toml:"urlPrefix"`
}

// CreateConfig returns a config instance.
func CreateConfig() *Config {
	return &Config{
		DragonflySecret: "",
		URLPrefix:       "",
	}
}

type Dragonfly2imgproxy struct {
	name   string
	config *Config
	next   http.Handler
}

// New returns a plugin instance.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if len(config.DragonflySecret) == 0 {
		return nil, errors.New("DragonflySecret required")
	}

	return &Dragonfly2imgproxy{
		name:   name,
		config: config,
		next:   next,
	}, nil
}

// ServeHTTP serves an HTTP request.
// Client errors are answered with 4xx and are not logged: Traefik's access log already records
// them, and Traefik turns plugin stderr into ERROR-level lines. Never log the secret, the signed
// message or the computed HMAC — that would let anyone with log access forge URLs.
func (d *Dragonfly2imgproxy) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	match := urlRegex.FindStringSubmatch(req.URL.Path)
	if len(match) < 2 {
		http.Error(rw, "Not a Dragonfly URL", http.StatusBadRequest)
		return
	}

	sha := req.URL.Query().Get("sha")
	if len(sha) == 0 {
		http.Error(rw, "Missing sha", http.StatusBadRequest)
		return
	}

	jobBytes, err := base64.RawURLEncoding.DecodeString(match[1])
	if err != nil {
		http.Error(rw, "Invalid job encoding", http.StatusBadRequest)
		return
	}

	var jobs [][]string
	if err := json.Unmarshal(jobBytes, &jobs); err != nil || !validJobs(jobs) {
		http.Error(rw, "Invalid job", http.StatusBadRequest)
		return
	}

	if !hmac.Equal([]byte(calculateSHA(d.config.DragonflySecret, jobs)), []byte(sha)) {
		http.Error(rw, "Invalid signature", http.StatusForbidden)
		return
	}

	imgproxyURL, err := generateImgproxyURL(d.config.URLPrefix, jobs)
	if err != nil {
		// Signed but unsupported by this plugin: worth one line so the gap gets noticed.
		log.Printf("[dragonfly2imgproxy] %v", err)
		http.Error(rw, "Unsupported job", http.StatusBadRequest)
		return
	}

	// convert=false: drop Accept so imgproxy keeps the original (traditional) format.
	if req.URL.Query().Get("convert") == "false" {
		req.Header.Del("Accept")
	}
	req.URL.Path = imgproxyURL
	req.URL.RawQuery = "" // clean query string
	req.RequestURI = imgproxyURL

	d.next.ServeHTTP(rw, req)
}

// validJobs checks the shape of every job before anything indexes into it, so malformed
// (and unsigned) input can never panic. It accepts only what Dragonfly's fetch(uid).thumb(geometry)
// produces: the signature covers the plain concatenation of the job parts, so any other shape
// (e.g. ["p","thumb100x100#"], a uid split over two fetches, unknown steps) could reuse a valid sha.
// shortcut: the format still can't tell uid "X"+thumb "G" from uid "XpthumbG"; harmless while no stored
// uid can end in "pthumb<geometry>"; a real fix needs a new signature format on the signing side.
func validJobs(jobs [][]string) bool {
	if len(jobs) == 0 || len(jobs[0]) != 2 || jobs[0][0] != "f" || jobs[0][1] == "" {
		return false
	}
	for _, job := range jobs[1:] {
		if len(job) != 3 || job[0] != "p" || job[1] != "thumb" {
			return false
		}
	}
	return true
}

func customEscape(s string) string {
	encoded := url.QueryEscape(s)
	// space -> %20
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	return encoded
}

// generateImgproxyURL builds the imgproxy path for already validated jobs.
func generateImgproxyURL(urlPrefix string, jobs [][]string) (string, error) {
	var urlBuilder strings.Builder
	var thumbBuilder strings.Builder

	urlBuilder.WriteString(urlPrefix)

	isGif := false
	isSvg := false

	for _, job := range jobs {
		switch job[0] {
		case "f": // fetch image
			filePath := job[1]
			dir, fileName := filepath.Split(filePath)
			urlBuilder.WriteString(filepath.Join(dir, customEscape(fileName)))

			lower := strings.ToLower(filePath)
			if strings.HasSuffix(lower, ".gif") {
				isGif = true
			}
			if strings.HasSuffix(lower, ".svg") {
				isSvg = true
			}
		case "p": // thumb (validJobs rejects every other processor)
			match := thumbRegex.FindStringSubmatch(job[2])
			if match == nil {
				return "", fmt.Errorf("unsupported thumb geometry %q", job[2])
			}
			width, height, operation := match[1], match[2], match[3]

			thumbBuilder.WriteString("/rs:")
			switch operation {
			case ">":
				thumbBuilder.WriteString("fit:" + width + ":" + height + ":0")
			case "#":
				// fill-down keeps Dragonfly's exact aspect ratio without upscaling small sources
				// (plain fill returned e.g. 600x500 for 600x600#); gravity defaults to centre.
				thumbBuilder.WriteString("fill-down:" + width + ":" + height)
			default:
				thumbBuilder.WriteString("fit:" + width + ":" + height)
			}
			if isGif { // force gif format
				thumbBuilder.WriteString("/f:gif")
			}
		}
	}

	var finalBuilder strings.Builder
	finalBuilder.WriteString("/insecure")
	finalBuilder.WriteString(thumbBuilder.String())
	if isSvg {
		finalBuilder.WriteString("/f:svg")
	}
	finalBuilder.WriteString("/plain/")
	finalBuilder.WriteString(urlBuilder.String())

	return finalBuilder.String(), nil
}

// calculateSHA returns the first 16 hex chars of HMAC-SHA256 over the Dragonfly job message,
// matching Dragonfly's ?sha= parameter. Callers must not log the result.
func calculateSHA(secret string, jobs [][]string) string {
	var builder strings.Builder
	for _, job := range jobs {
		switch job[0] {
		case "f": // fetch + url
			builder.WriteString("f")
			builder.WriteString(job[1])
		case "p": // process + thumb + size
			builder.WriteString("p")
			builder.WriteString(job[1])
			if len(job) > 2 {
				builder.WriteString(job[2])
			}
		}
	}
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(builder.String()))
	return hex.EncodeToString(h.Sum(nil))[:shaLength]
}
