// Package packages reads release metadata from fixed public catalogues.
// No package artifacts, arbitrary redirects or inventory-derived requests.
package packages

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	nodeURL  = "https://nodejs.org/dist/index.json"
	netRoot  = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/"
	maxBytes = 16 << 20
)

var (
	errInvalid = errors.New("invalid release metadata")
	errLimited = errors.New("provider rate limited")
	pyName     = regexp.MustCompile("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
	npmName    = regexp.MustCompile("^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
	normalize  = regexp.MustCompile("[-_.]+")
	channel    = regexp.MustCompile("^[1-9][0-9]?[.]0$")
	version    = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_!+.~-]{0,119}$")
	numeric    = regexp.MustCompile("^[0-9]+([.][0-9]+)*$")
)

type target struct {
	Source, Name string
	High         bool
}
type release struct {
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	URL        string     `json:"url"`
	PURL       string     `json:"purl,omitempty"`
	Date       *time.Time `json:"date"`
	Pre        bool       `json:"pre"`
	Deprecated bool       `json:"deprecated"`
	Withdrawn  bool       `json:"withdrawn"`
	Latest     bool       `json:"latest"`
}

func canon(s string) string { return normalize.ReplaceAllString(strings.ToLower(s), "-") }
func (t target) endpoint() string {
	if len(t.Name) > 214 {
		return ""
	}
	switch t.Source {
	case "maven", "nuget", "github", "vendor":
		return t.enterpriseURL(0)
	case "nodejs":
		if t.Name == "nodejs" {
			return nodeURL
		}
	case "dotnet":
		if channel.MatchString(t.Name) {
			return netRoot + t.Name + "/releases.json"
		}
	case "pypi":
		if pyName.MatchString(t.Name) && canon(t.Name) == t.Name {
			return "https://pypi.org/simple/" + t.Name + "/"
		}
	case "npm":
		if npmName.MatchString(t.Name) {
			return "https://registry.npmjs.org/" + strings.ReplaceAll(t.Name, "/", "%2F")
		}
	}
	return ""
}

// The npm and PyPI documents contain every version's metadata. Keep
// the smaller vendor ceiling and bound decoded bytes even for gzip.
func responseLimit(endpoint string) int {
	if endpoint == vendors["mongodb"] {
		return 64 << 20
	}
	if strings.HasPrefix(endpoint, "https://pypi.org/simple/") || strings.HasPrefix(endpoint, "https://registry.npmjs.org/") {
		return 48 << 20
	}
	return maxBytes
}

func get(ctx context.Context, c *http.Client, endpoint, etag string) ([]byte, string, error) {
	if endpoint == "" {
		return nil, "", errInvalid
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "TigerFetch/1 (public release metadata)")
	req.Header.Set("Accept", "application/json")
	if strings.HasPrefix(endpoint, "https://pypi.org/simple/") {
		req.Header.Set("Accept", "application/vnd.pypi.simple.v1+json")
	}
	if endpoint == vendors["postgresql"] || endpoint == vendors["jenkins"] || endpoint == vendors["git"] || endpoint == vendors["go"] {
		req.Header.Set("Accept", "text/html, */*")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == 304 && etag != "" {
		return nil, etag, nil
	}
	if res.StatusCode == 429 {
		return nil, "", errLimited
	}
	if res.StatusCode != 200 {
		return nil, "", fmt.Errorf("registry HTTP %d", res.StatusCode)
	}
	limit := responseLimit(endpoint)
	if res.ContentLength > int64(limit) {
		return nil, "", errInvalid
	}
	var buffer bytes.Buffer
	_, err = buffer.ReadFrom(io.LimitReader(res.Body, int64(limit)+1))
	data := buffer.Bytes()
	if err != nil {
		return nil, "", err
	}
	if len(data) > limit || len(data) == 0 {
		return nil, "", errInvalid
	}
	tag := res.Header.Get("ETag")
	if len(tag) > 300 {
		tag = ""
	}
	return data, tag, nil
}

func channels(b []byte) ([]target, error) {
	var v struct {
		Index []struct {
			Channel string `json:"channel-version"`
		} `json:"releases-index"`
	}
	if json.Unmarshal(b, &v) != nil {
		return nil, errInvalid
	}
	var out []target
	for _, r := range v.Index {
		if channel.MatchString(r.Channel) && (len(r.Channel) > 3 || r.Channel >= "6.0") {
			out = append(out, target{"dotnet", r.Channel, true})
		}
	}
	if len(out) == 0 || len(out) > 24 {
		return nil, errInvalid
	}
	return out, nil
}

func day(s string) *time.Time {
	d, e := time.Parse(time.DateOnly, s)
	if e != nil {
		return nil
	}
	return &d
}

func (t target) parse(data []byte) ([]release, error) {
	if t.endpoint() == "" {
		return nil, errInvalid
	}
	var rows []release
	var err error
	switch t.Source {
	case "vendor":
		rows, err = t.vendor(data)
	case "pypi":
		rows, err = t.python(data)
	case "npm":
		rows, err = t.npm(data)
	case "nodejs":
		rows, err = t.node(data)
	case "dotnet":
		rows, err = t.dotnet(data)
	}
	if err != nil {
		return nil, err
	}
	return t.validated(rows)
}

func (t target) validated(rows []release) ([]release, error) {
	if len(rows) == 0 || len(rows) > 5000 {
		return nil, errInvalid
	}
	seen := make(map[string]bool)
	for i := range rows {
		r := &rows[i]
		key := r.Name + ":" + r.Version
		if !version.MatchString(r.Version) || seen[key] || r.Date != nil && (r.Date.Year() < 1980 || r.Date.After(time.Now().Add(24*time.Hour))) {
			return nil, errInvalid
		}
		seen[key] = true
		stable := numeric.MatchString(r.Version) || t.Source == "maven" && stableJava.MatchString(r.Version)
		r.Pre = r.Pre || !stable
		if t.Source == "npm" || t.Source == "pypi" {
			r.PURL = "pkg:" + t.Source + "/" + strings.ReplaceAll(t.Name, "@", "%40") + "@" + url.PathEscape(r.Version)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name+":"+rows[i].Version < rows[j].Name+":"+rows[j].Version })
	return rows, nil
}

func (t target) npm(data []byte) ([]release, error) {
	var v struct {
		Name     string
		Versions map[string]struct {
			Name, Version string
			Deprecated    json.RawMessage
		}
		Time map[string]time.Time
		Tags map[string]string `json:"dist-tags"`
	}
	if json.Unmarshal(data, &v) != nil || v.Name != t.Name {
		return nil, errInvalid
	}
	var rows []release
	for s, m := range v.Versions {
		if m.Name != t.Name || m.Version != s {
			return nil, errInvalid
		}
		r := release{Name: t.Name, Version: s, URL: "https://www.npmjs.com/package/" + t.Name + "/v/" + s, Latest: s == v.Tags["latest"]}
		if d, ok := v.Time[s]; ok {
			r.Date = &d
		}
		switch string(m.Deprecated) {
		case "", "false", "null", "\"\"":
		default:
			r.Deprecated = true
		}
		rows = append(rows, r)
	}
	if v.Tags["latest"] != "" && v.Versions[v.Tags["latest"]].Version == "" {
		return nil, errInvalid
	}
	return rows, nil
}

// Match only unambiguous wheels and source archives. Never use file URLs.
func (t target) python(data []byte) ([]release, error) {
	var v struct {
		Name     string
		Versions []string
		Status   struct{ Status string } `json:"project-status"`
		Files    []struct {
			Filename string
			Upload   *time.Time `json:"upload-time"`
			Yanked   json.RawMessage
		}
	}
	if json.Unmarshal(data, &v) != nil || canon(v.Name) != t.Name {
		return nil, errInvalid
	}
	records := map[string]*release{}
	for _, s := range v.Versions {
		if !version.MatchString(s) || records[s] != nil {
			return nil, errInvalid
		}
		records[s] = &release{Name: t.Name, Version: s, URL: "https://pypi.org/project/" + t.Name + "/" + s + "/", Withdrawn: true, Deprecated: v.Status.Status != "" && v.Status.Status != "active"}
	}
	for _, f := range v.Files {
		var n, s string
		if strings.HasSuffix(f.Filename, ".whl") {
			p := strings.Split(f.Filename, "-")
			if len(p) < 5 {
				continue
			}
			n, s = p[0], p[1]
		} else {
			for _, suffix := range []string{".tar.gz", ".zip", ".tar.bz2", ".tar.xz"} {
				if a, ok := strings.CutSuffix(f.Filename, suffix); ok {
					if i := strings.LastIndex(a, "-"); i > 0 {
						n, s = a[:i], a[i+1:]
					}
					break
				}
			}
		}
		r := records[s]
		if r == nil || canon(n) != t.Name {
			continue
		}
		if string(f.Yanked) == "false" {
			r.Withdrawn = false
		}
		if f.Upload != nil && (r.Date == nil || f.Upload.Before(*r.Date)) {
			r.Date = f.Upload
		}
	}
	var rows []release
	for _, r := range records {
		rows = append(rows, *r)
	}
	return rows, nil
}

func (t target) node(data []byte) ([]release, error) {
	var v []struct {
		Version, Date string
		Files         []string
	}
	if json.Unmarshal(data, &v) != nil {
		return nil, errInvalid
	}
	var rows []release
	for _, m := range v {
		d := day(m.Date)
		if d == nil || !strings.HasPrefix(m.Version, "v") {
			return nil, errInvalid
		}
		rows = append(rows, release{Name: t.Name, Version: m.Version[1:], Date: d, URL: "https://nodejs.org/dist/" + m.Version + "/", Withdrawn: len(m.Files) == 0})
	}
	return rows, nil
}

func (t target) dotnet(data []byte) ([]release, error) {
	type component struct{ Version string }
	var v struct {
		Channel  string `json:"channel-version"`
		Releases []struct {
			Date         string `json:"release-date"`
			Runtime, SDK component
			SDKs         []component
		}
	}
	if json.Unmarshal(data, &v) != nil || v.Channel != t.Name {
		return nil, errInvalid
	}
	byVersion := map[string]release{}
	for _, m := range v.Releases {
		d := day(m.Date)
		if d == nil {
			return nil, errInvalid
		}
		entries := append([]component{m.Runtime, m.SDK}, m.SDKs...)
		for i, c := range entries {
			if c.Version == "" {
				continue
			}
			if !strings.HasPrefix(c.Version, t.Name+".") {
				return nil, errInvalid
			}
			name := "dotnet"
			if i > 0 {
				name = "dotnet-sdk"
			}
			k := name + ":" + c.Version
			if old, ok := byVersion[k]; !ok || d.Before(*old.Date) {
				byVersion[k] = release{Name: name, Version: c.Version, Date: d, URL: t.endpoint()}
			}
		}
	}
	var rows []release
	for _, r := range byVersion {
		rows = append(rows, r)
	}
	return rows, nil
}
