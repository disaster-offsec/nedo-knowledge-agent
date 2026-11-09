package note

import (
	"strings"
)

type Note struct {
	ID		int
	Topic	string
	Title	string
	Text	string
	Tags	[]string
}

func ParseTags(s string) []string {
    var tags []string
    for _, part := range strings.Split(s, ",") {
        tag := strings.ToLower(strings.TrimSpace(part))
        if tag != "" {
            tags = append(tags, tag)
        }
    }
    return tags
}
