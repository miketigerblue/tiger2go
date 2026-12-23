package packages

import (
	"encoding/json"
	"regexp"
	"time"
)

var vendors = map[string]string{
	"go":         "https://go.dev/doc/devel/release",
	"postgresql": "https://www.postgresql.org/docs/release/",
	"git":        "https://www.kernel.org/pub/software/scm/git/",
	"jenkins":    "https://www.jenkins.io/changelog/",
	"mongodb":    "https://downloads.mongodb.org/full.json",
}

// Read only the version-bearing elements. Directory modification times and
// the current date are never used as substitutes for publication dates.
var entries = map[string]*regexp.Regexp{
	"go":         regexp.MustCompile(`<(?:h2|p) id="go[0-9.]+">\s*go([0-9.]+)\s*\(released ([0-9-]+)\)`),
	"postgresql": regexp.MustCompile(`href="/docs/release/([0-9]+(?:[.][0-9]+)+)/"`),
	"git":        regexp.MustCompile(`href="git-([0-9]+(?:[.][0-9]+)+)\.tar\.xz"`),
	"jenkins":    regexp.MustCompile(`data-version='([0-9.]+)'[^>]*>[^<]*<a [^>]*>[^<]+</a>\s*</h3>\s*<div class='app-releases__item__date'>\s*([a-zA-Z]+ [0-9]+, [0-9]{4})\s*</div>`),
}

func (t target) vendor(b []byte) ([]release, error) {
	var rows []release
	if t.Name == "mongodb" {
		var response struct {
			Versions []struct {
				Version, Date string
				Production    bool `json:"production_release"`
				Candidate     bool `json:"release_candidate"`
				Development   bool `json:"development_release"`
			}
		}
		if json.Unmarshal(b, &response) != nil {
			return nil, errInvalid
		}
		for _, v := range response.Versions {
			if !v.Production || v.Candidate || v.Development || !numeric.MatchString(v.Version) {
				continue
			}
			stamp, err := time.Parse("01/02/2006", v.Date)
			if err != nil {
				return nil, errInvalid
			}
			rows = append(rows, release{Name: t.Name, Version: v.Version, URL: t.endpoint(), Date: &stamp})
		}
	} else {
		pattern, ok := entries[t.Name]
		if !ok {
			return nil, errInvalid
		}
		for _, m := range pattern.FindAllSubmatch(b, 5001) {
			item := release{Name: t.Name, Version: string(m[1]), URL: t.endpoint()}
			switch t.Name {
			case "go", "jenkins":
				layout := time.DateOnly
				if t.Name == "jenkins" {
					layout = "January 2, 2006"
				}
				stamp, err := time.Parse(layout, string(m[2]))
				if err != nil {
					return nil, errInvalid
				}
				item.Date = &stamp
				if t.Name == "go" {
					item.URL += "#go" + item.Version
				} else {
					item.URL += item.Version + "/"
				}
			case "postgresql":
				item.URL += item.Version + "/"
			}
			rows = append(rows, item)
		}
	}
	if len(rows) < 10 {
		return nil, errInvalid
	}
	return rows, nil
}
