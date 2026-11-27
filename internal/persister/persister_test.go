package persister

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"note-agent/internal/note"
)

func TestRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.json")
	p := NewInFilePersister(path)

	// Первый запуск: файла ещё нет, получаем fs.ErrNotExist.
	_, err := p.Load()
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("хотели fs.ErrNotExist, получили: %v", err)
	}

	// Сохраняем снимок и читаем обратно.
	want := Snapshot{
		Notes: []note.Note{
			{ID: 1, Topic: "recon", Title: "nmap", Text: "базовое сканирование", Tags: []string{"net"}},
			{ID: 2, Topic: "web", Title: "sqli", Tags: []string{"web", "owasp"}},
		},
		NextID: 3,
	}
	if err := p.Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := p.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("снимок не совпал:\n got:  %+v\n want: %+v", got, want)
	}

	// Перезапись поверх существующего файла не должна дублировать данные.
	want.NextID = 4
	if err := p.Save(want); err != nil {
		t.Fatalf("Save (перезапись): %v", err)
	}
	got, err = p.Load()
	if err != nil {
		t.Fatalf("Load (перезапись): %v", err)
	}
	if got.NextID != 4 {
		t.Fatalf("next_id после перезаписи: %d", got.NextID)
	}
}

func TestEmptyFileMeansFirstRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.json")
	p := NewInFilePersister(path)

	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := p.Load()
	if err != nil {
		t.Fatalf("пустой файл не должен быть ошибкой: %v", err)
	}
	if len(s.Notes) != 0 || s.NextID != 0 {
		t.Fatalf("хотели пустой снимок, получили: %+v", s)
	}
}

// Непустой JSON без next_id (например, {}) -- повреждённое состояние,
// а не первый запуск: иначе первое же сохранение молча затёрло бы такой файл.
func TestEmptyObjectMeansCorruptedState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.json")
	p := NewInFilePersister(path)

	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Load(); err == nil {
		t.Fatal("JSON без next_id должен быть ошибкой загрузки")
	}

	// Файл из одних пробелов -- всё ещё пустой файл, первый запуск.
	if err := os.WriteFile(path, []byte(" \n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := p.Load()
	if err != nil {
		t.Fatalf("пустой файл не должен быть ошибкой: %v", err)
	}
	if len(s.Notes) != 0 || s.NextID != 0 {
		t.Fatalf("хотели пустой снимок, получили: %+v", s)
	}
}

// Регресс-тест на сценарий препода: мусор после корректного JSON-снимка
// должен давать ошибку загрузки, а не тихую загрузку первого объекта.
func TestLoadRejectsTrailingData(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.json")
	p := NewInFilePersister(path)

	if err := p.Save(Snapshot{
		Notes:  []note.Note{{ID: 1, Topic: "recon", Title: "nmap", Text: "сканирование", Tags: []string{"net"}}},
		NextID: 2,
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("garbage after snapshot"); err != nil {
		t.Fatal(err)
	}
	f.Close()

	if _, err := p.Load(); err == nil {
		t.Fatal("хотели ошибку при данных после JSON-снимка, получили nil")
	}
} 
