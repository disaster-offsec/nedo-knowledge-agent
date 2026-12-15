package services

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

type githubTreeResponse struct {
	Tree []struct {
		Path string `json:"path"`
		Type string `json:"type"`
	} `json:"tree"`
}

type WriteupService struct {
	client      HTTPDoer
	apiBaseURL  string
	htmlBaseURL string
}

func NewWriteupService(client HTTPDoer) *WriteupService {
	return &WriteupService{
		client:      client,
		apiBaseURL:  "https://api.github.com/repos/disaster-offsec/ctf-writeups/git/trees/main?recursive=1",
		htmlBaseURL: "https://github.com/disaster-offsec/ctf-writeups/blob/main/",
	}
}

func (s *WriteupService) Search(query string) ([]Writeup, error) {
	req, err := http.NewRequest(http.MethodGet, s.apiBaseURL, nil)
	if err != nil {
		return nil, fmt.Errorf("создание запроса: %w", err)
	}

	req.Header.Set("User-Agent", "nedo-knowledge-agent")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("сетевая ошибка: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ошибка HTTP %d: %w", resp.StatusCode, ErrStatusNotOK)
	}

	var respData githubTreeResponse
	if err := json.NewDecoder(resp.Body).Decode(&respData); err != nil {
		return nil, fmt.Errorf("декодирование JSON: %w", err)
	}

	// Отличаем {} (поле tree отсутствует — некорректный ответ)
	// от "tree": [] (корректное пустое дерево — просто нет результатов)
	if respData.Tree == nil {
		return nil, fmt.Errorf("некорректный ответ GitHub API: отсутствует дерево файлов")
	}

	var results []Writeup
	queryLower := strings.ToLower(query)

	for _, item := range respData.Tree {
		// Фильтруем только README.md файлы (сами райтапы), а не картинки/скрипты
		if item.Type == "blob" &&
			strings.HasSuffix(item.Path, "README.md") &&
			strings.Contains(strings.ToLower(item.Path), queryLower) {

			// Формируем заголовок из пути: "picoctf-trainings/web/easy/cookies/README.md" → "picoctf-trainings: cookies"
			parts := strings.Split(item.Path, "/")
			var title string
			if len(parts) >= 4 {
				// Формат: <event>/<category>/<difficulty>/<challenge>/README.md
				title = parts[0] + ": " + parts[len(parts)-2]
			} else {
				title = parts[0]
			}

			results = append(results, Writeup{
				Path:  item.Path,
				URL:   s.htmlBaseURL + item.Path,
				Title: title,
			})
		}
	}

	return results, nil
}
