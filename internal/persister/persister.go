package persister

import (
	"encoding/json"
	"errors"
	"io"
	"os"

	"note-agent/internal/note"
)

type Persister interface {
	Load() (Snapshot, error)
	Save(s Snapshot) error
}

type Snapshot struct {
	Notes  []note.Note `json:"notes"`
	NextID int         `json:"next_id"`
}

type InFilePersister struct {
	fileName string
}

func NewInFilePersister(fileName string) *InFilePersister {
	return &InFilePersister{fileName: fileName}
}

func (l *InFilePersister) Load() (Snapshot, error) {
	f, err := os.Open(l.fileName)
	if err != nil {
		return Snapshot{}, err
	}
	defer f.Close()

	var s Snapshot
	if err := json.NewDecoder(f).Decode(&s); err != nil {
		if errors.Is(err, io.EOF) {
			// Файл есть, но пуст (например, создан вручную) ->
			// -> считаем первым запуском.
			return Snapshot{}, nil
		}
		return Snapshot{}, err
	}
	return s, nil
}

func (l *InFilePersister) Save(s Snapshot) error {
	// Сначала сериализуем в память: если данные не сериализуются,
	// старый файл останется нетронутым.
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	f, err := os.Create(l.fileName)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = f.Write(data)
	return err
}
