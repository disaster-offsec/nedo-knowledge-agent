package persister

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	// Читаем файл целиком: Decoder.Decode читает только первый JSON-объект
	// и молча игнорирует всё, что идёт после него.
	data, err := os.ReadFile(l.fileName)
	if err != nil {
		return Snapshot{}, err
	}

	if len(bytes.TrimSpace(data)) == 0 {
		// Файл есть, но пуст (например, создан вручную) ->
		// -> считаем первым запуском.
		return Snapshot{}, nil
	}

	var s Snapshot
	// Unmarshal валидирует весь буфер: мусор после снимка даст ошибку,
	// а не тихую загрузку первого объекта.
	if err := json.Unmarshal(data, &s); err != nil {
		return Snapshot{}, err
	}

	if s.NextID < 1 {
		return Snapshot{}, fmt.Errorf("некорректный next_id в снимке: %d", s.NextID)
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
