package storage

import (
	"errors"
	"testing"

	"note-agent/internal/note"
)

func TestAddGetDelete(t *testing.T) {
	kb := New()
	n1 := kb.Add("recon", "nmap", "сканер портов", "net, recon")
	n2 := kb.Add(" Web ", "sqli", "инъекции", "web,owasp,web")

	// ID последовательные, тема и теги нормализованы.
	if n1.ID != 1 || n2.ID != 2 {
		t.Fatalf("хотели ID 1 и 2, получили %d и %d", n1.ID, n2.ID)
	}
	if n2.Topic != "web" || len(n2.Tags) != 2 {
		t.Fatalf("нормализация не сработала: %+v", n2)
	}
	if len(kb.List()) != 2 {
		t.Fatalf("хотели 2 заметки, получили %d", len(kb.List()))
	}

	if got, err := kb.Get(2); err != nil || got.Title != "sqli" {
		t.Fatalf("Get(2): %v, %+v", err, got)
	}
	if _, err := kb.Get(3); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(3): хотели ErrNotFound, получили %v", err)
	}

	// Удаление убирает только целевую заметку, нумерация не сбрасывается.
	if err := kb.Delete(1); err != nil {
		t.Fatalf("Delete(1): %v", err)
	}
	if err := kb.Delete(1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("повторный Delete(1): хотели ErrNotFound, получили %v", err)
	}
	if _, err := kb.Get(2); err != nil {
		t.Fatalf("заметка #2 должна была остаться: %v", err)
	}
	if kb.NextID() != 3 {
		t.Fatalf("nextID после удаления не должен меняться: %d", kb.NextID())
	}
}

func TestFind(t *testing.T) {
	kb := New()
	kb.Add("recon", "nmap", "сканирование портов", "net")
	kb.Add("web", "sqli", "SQL injection", "owasp")

	if got := kb.Find("OWASP"); len(got) != 1 || got[0].ID != 2 {
		t.Fatalf("поиск по тегу без учёта регистра: %+v", got)
	}
	if got := kb.Find("скан"); len(got) != 1 || got[0].ID != 1 {
		t.Fatalf("поиск по тексту: %+v", got)
	}
	if got := kb.Find("sql injection"); len(got) != 1 || got[0].ID != 2 {
		t.Fatalf("поиск по заголовку и тексту: %+v", got)
	}
	if got := kb.Find("неттакогослова"); len(got) != 0 {
		t.Fatalf("пустой результат: %+v", got)
	}
}

func TestRestore(t *testing.T) {
	kb := New()
	snap := []note.Note{
		{ID: 1, Topic: "recon", Title: "nmap"},
		{ID: 2, Topic: "web", Title: "sqli"},
	}
	if err := kb.Restore(snap, 3); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if kb.NextID() != 3 || len(kb.List()) != 2 {
		t.Fatalf("состояние не восстановлено: nextID=%d, notes=%d", kb.NextID(), len(kb.List()))
	}

	// Битые снимки отвергаются, состояние не меняется.
	if err := kb.Restore(snap, 2); err == nil {
		t.Fatal("ID заметки >= nextID должен быть ошибкой")
	}
	if err := kb.Restore(snap, 0); err == nil {
		t.Fatal("nextID < 1 должен быть ошибкой")
	}
	if kb.NextID() != 3 {
		t.Fatalf("после неудачного Restore состояние не должно меняться: %d", kb.NextID())
	}
}
