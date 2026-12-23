package packages

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	mavenID    = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_-]*([.][a-zA-Z0-9_-]+)*$")
	nugetID    = regexp.MustCompile("^[a-z0-9_][a-z0-9_-]*([.][a-z0-9_-]+)*$")
	stableJava = regexp.MustCompile("(?i)^[0-9]+([.][0-9]+)*([.-](final|ga|release|sp[0-9]+))?$")
)

// Keys are reviewed upstream owners, values are the only tag prefixes to strip.
// Do not infer ownership from an advisory, URL, or an unqualified product name.
var repositories = map[string]string{
	"kubernetes/kubernetes": "v", "moby/moby": "v", "hashicorp/terraform": "v", "grafana/grafana": "v",
	"redis/redis": "", "openssl/openssl": "openssl-", "keycloak/keycloak": "", "hashicorp/vault": "v",
	"prometheus/prometheus": "v", "containerd/containerd": "v", "helm/helm": "v", "etcd-io/etcd": "v",
}

const registration = "https://api.nuget.org/v3/registration5-gz-semver2/"

func (t target) enterpriseURL(page int) string {
	if page < 0 || len(t.Name) > 214 {
		return ""
	}
	switch t.Source {
	case "maven":
		group, artifact, ok := strings.Cut(t.Name, ":")
		if ok && mavenID.MatchString(group) && mavenID.MatchString(artifact) {
			return "https://central.sonatype.com/solrsearch/select?q=" + url.QueryEscape("g:"+group+" AND a:"+artifact) + "&core=gav&rows=5000&wt=json"
		}
	case "nuget":
		if len(t.Name) <= 100 && nugetID.MatchString(t.Name) {
			return registration + t.Name + "/index.json"
		}
	case "github":
		if _, ok := repositories[t.Name]; ok {
			return "https://api.github.com/repos/" + t.Name + "/releases?per_page=100&page=" + strconv.Itoa(page+1)
		}
	case "vendor":
		return vendors[t.Name]
	}
	return ""
}

func (t target) mavenPage(data []byte) ([]release, error) {
	var body struct {
		ResponseHeader struct{ Status int }
		Response       struct {
			NumFound, Start int
			Docs            []struct {
				G, A, V, RepositoryID string
				Timestamp             int64
			}
		}
	}
	if json.Unmarshal(data, &body) != nil || body.ResponseHeader.Status != 0 {
		return nil, errInvalid
	}
	r := body.Response
	if r.Start != 0 || r.NumFound < 1 || r.NumFound > 5000 || len(r.Docs) != r.NumFound {
		return nil, errInvalid
	}
	var out []release
	for _, d := range r.Docs {
		if d.G+":"+d.A != t.Name || d.RepositoryID != "central" || !version.MatchString(d.V) {
			return nil, errInvalid
		}
		item := release{Name: t.Name, Version: d.V, URL: "https://central.sonatype.com/artifact/" + d.G + "/" + d.A + "/" + d.V, PURL: "pkg:maven/" + d.G + "/" + d.A + "@" + d.V}
		if d.Timestamp > 0 {
			v := time.UnixMilli(d.Timestamp).UTC()
			item.Date = &v
		}
		out = append(out, item)
	}
	return out, nil
}

type catalogPage struct {
	ID           string `json:"@id"`
	Lower, Upper string
	Count        int
	Items        []struct {
		CatalogEntry struct {
			ID, Version string
			Published   *time.Time
			Listed      *bool
			Deprecation json.RawMessage
		}
	}
}

type nextPage func(string) ([]byte, error)

func (t target) nuget(data []byte, fetch nextPage) ([]release, error) {
	var index struct {
		ID    string `json:"@id"`
		Count int
		Items []catalogPage
	}
	if json.Unmarshal(data, &index) != nil || index.ID != t.endpoint() || index.Count != len(index.Items) || index.Count < 1 || index.Count > 80 {
		return nil, errInvalid
	}
	var rows []release
	for _, p := range index.Items {
		if !version.MatchString(p.Lower) || !version.MatchString(p.Upper) || p.Count < 1 || p.Count > 5000-len(rows) {
			return nil, errInvalid
		}
		if p.Items == nil {
			// Reconstruct the page at the fixed host. Never follow arbitrary links.
			want := registration + t.Name + "/page/" + strings.ToLower(p.Lower) + "/" + strings.ToLower(p.Upper) + ".json"
			if p.ID != want {
				return nil, errInvalid
			}
			b, err := fetch(want)
			if err != nil {
				return nil, err
			}
			var page catalogPage
			if json.Unmarshal(b, &page) != nil || page.ID != want || page.Count != p.Count || page.Lower != p.Lower || page.Upper != p.Upper {
				return nil, errInvalid
			}
			p = page
		}
		if len(p.Items) != p.Count || p.Items[0].CatalogEntry.Version != p.Lower || p.Items[p.Count-1].CatalogEntry.Version != p.Upper {
			return nil, errInvalid
		}
		for _, entry := range p.Items {
			d := entry.CatalogEntry
			if !strings.EqualFold(d.ID, t.Name) || !version.MatchString(d.Version) {
				return nil, errInvalid
			}
			gone := d.Listed != nil && !*d.Listed
			if d.Published != nil && d.Published.Year() == 1900 {
				gone = true
				d.Published = nil
			}
			rows = append(rows, release{Name: t.Name, Version: d.Version, Date: d.Published, Withdrawn: gone, Deprecated: len(d.Deprecation) > 0 && string(d.Deprecation) != "null", URL: "https://www.nuget.org/packages/" + t.Name + "/" + d.Version, PURL: "pkg:nuget/" + t.Name + "@" + d.Version})
		}
	}
	return rows, nil
}

func (t target) githubPage(b []byte) ([]release, bool, error) {
	var entries []struct {
		Tag               string `json:"tag_name"`
		Link              string `json:"html_url"`
		Draft, Prerelease *bool
		Published         *time.Time `json:"published_at"`
	}
	if json.Unmarshal(b, &entries) != nil || entries == nil || len(entries) > 100 {
		return nil, false, errInvalid
	}
	var rows []release
	for _, item := range entries {
		if item.Draft == nil || item.Prerelease == nil || item.Tag == "" {
			return nil, false, errInvalid
		}
		if *item.Draft {
			continue
		}
		v, ok := strings.CutPrefix(item.Tag, repositories[t.Name])
		if !ok || !version.MatchString(v) || v[0] < '0' || v[0] > '9' {
			continue
		}
		want := "https://github.com/" + t.Name + "/releases/tag/" + item.Tag
		// Release links may percent-encode the literal plus in a build
		// label. Store one canonical path for both forms. Never decode
		// arbitrary input or allow alternate hosts, paths or queries.
		if item.Published == nil || (item.Link != want && item.Link != strings.ReplaceAll(want, "+", "%2B")) {
			return nil, false, errInvalid
		}
		rows = append(rows, release{Name: t.Name, Version: v, Date: item.Published, Pre: *item.Prerelease, URL: want})
	}
	return rows, len(entries) == 100, nil
}

// A head-page ETag cannot validate changes on older pages. Publish only
// complete sets and avoid re-writing unchanged multi-page responses.
func (t target) pages(ctx context.Context, c *http.Client, first []byte, old string) ([]release, string, error) {
	totalBytes := len(first)
	fetch := func(endpoint string) ([]byte, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
		b, _, err := get(ctx, c, endpoint, "")
		totalBytes += len(b)
		if totalBytes > 64<<20 {
			return nil, errInvalid
		}
		return b, err
	}
	var rows []release
	var err error
	switch t.Source {
	case "maven":
		rows, err = t.mavenPage(first)
	case "nuget":
		rows, err = t.nuget(first, fetch)
	case "github":
		b := first
		for i := 0; ; i++ {
			var part []release
			var more bool
			part, more, err = t.githubPage(b)
			if err != nil {
				return nil, "", err
			}
			rows = append(rows, part...)
			if !more {
				break
			}
			if i >= 49 {
				return nil, "", errInvalid
			}
			b, err = fetch(t.enterpriseURL(i + 1))
			if err != nil {
				return nil, "", err
			}
		}
	}
	if err != nil {
		return nil, "", err
	}
	rows, err = t.validated(rows)
	if err != nil {
		return nil, "", err
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return nil, "", err
	}
	hash := fmt.Sprintf("history-%x", sha256.Sum256(data))
	if hash == old {
		return nil, old, nil
	}
	return rows, hash, nil
}
