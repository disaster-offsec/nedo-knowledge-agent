package services

import (
	"net/http"
)

type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

type Writeup struct {
	Path  string
	URL   string
	Title string 
}

type CVEInfo struct {
	ID      string  `json:"id"`
	Summary string  `json:"summary"`
	CVSS    float64 `json:"cvss"`
}

type CWEInfo struct {
	ID          string `json:"@ID"`
	Name        string `json:"@Name"`
	Description string `json:"Description"`
}
