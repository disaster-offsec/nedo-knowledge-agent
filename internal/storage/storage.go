package storage

import (
    "errors"
    "strings"

	"note-agent/internal/note"
)

var ErrNotFound = errors.New("заметка с таким ID не найдена")

type KnowledgeBase struct {
    notes  []note.Note
    nextID int
}

func New() *KnowledgeBase {
    return &KnowledgeBase{nextID: 1}
}

func (kb *KnowledgeBase) Add(topic, title, text, tags string) note.Note {
    new_note := note.Note{
        ID:    kb.nextID,
        Topic: strings.ToLower(strings.TrimSpace(topic)),
        Title: strings.TrimSpace(title),
        Text:  strings.TrimSpace(text),
        Tags:  note.ParseTags(tags),
    }
    kb.notes = append(kb.notes, new_note)
    kb.nextID++
    return new_note
}

func (kb *KnowledgeBase) List() []note.Note {
    return kb.notes
}

func (kb *KnowledgeBase) Find(query string) []note.Note {
    q := strings.ToLower(query)
    var found []note.Note
    for _, n := range kb.notes {
        if strings.Contains(strings.ToLower(n.Topic), q) ||
            strings.Contains(strings.ToLower(n.Title), q) ||
            strings.Contains(strings.ToLower(n.Text), q) ||
            containsFold(n.Tags, q) {
            found = append(found, n)
        }
    }
    return found
}

func (kb *KnowledgeBase) Get(id int) (note.Note, error) {
    for _, n := range kb.notes {
        if n.ID == id {
            return n, nil
        }
    }
    return note.Note{}, ErrNotFound
}

func containsFold(list []string, q string) bool {
    for _, s := range list {
        if strings.Contains(strings.ToLower(s), q) {
            return true
        }
    }
    return false
}
