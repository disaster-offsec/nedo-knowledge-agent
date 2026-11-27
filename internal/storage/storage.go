package storage

import (
	"errors"
	"fmt"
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
	newNote := note.Note{
		ID:    kb.nextID,
		Topic: strings.ToLower(strings.TrimSpace(topic)),
		Title: strings.TrimSpace(title),
		Text:  strings.TrimSpace(text),
		Tags:  note.ParseTags(tags),
	}
	kb.notes = append(kb.notes, newNote)
	kb.nextID++
	return newNote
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

func (kb *KnowledgeBase) Delete(id int) error {
	for i, n := range kb.notes {
		if n.ID == id {
			kb.notes = append(kb.notes[:i], kb.notes[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (kb *KnowledgeBase) NextID() int {
	return kb.nextID
}

// Restore заменяет состояние базы снимком из хранилища.
// Проверяет согласованность снимка: nextID >= 1 и больше любого ID заметки,
// иначе после перезапуска Add выдаст уже занятый ID.
func (kb *KnowledgeBase) Restore(notes []note.Note, nextID int) error {
	if nextID < 1 {
		return fmt.Errorf("некорректный nextID: %d", nextID)
	}
	for _, n := range notes {
		if n.ID >= nextID {
			return fmt.Errorf("некорректный снимок: ID заметки %d >= nextID %d", n.ID, nextID)
		}
	}
	kb.notes = notes
	kb.nextID = nextID
	return nil
}

func containsFold(list []string, q string) bool {
	for _, s := range list {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}
