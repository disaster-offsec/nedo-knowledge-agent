package services

import (
	"encoding/json"
	"fmt"
	"net/http"
)

type CVEService struct {
	client  HTTPDoer
	baseURL string
}

func NewCVEService(client HTTPDoer) *CVEService {
	return &CVEService{
		client:  client,
		baseURL: "https://cve.circl.lu/api/cve/",
	}
}

func (s *CVEService) Search(query string) (CVEInfo, error) {
	req, err := http.NewRequest(http.MethodGet, s.baseURL+query, nil)
	if err != nil {
		return CVEInfo{}, fmt.Errorf("создание запроса: %w", err)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return CVEInfo{}, fmt.Errorf("сетевая ошибка: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return CVEInfo{}, fmt.Errorf("ошибка HTTP %d: %w", resp.StatusCode, ErrStatusNotOK)
	}

	// Парсим полный ответ CVE JSON 5.1
	var fullResp struct {
		CVEMetadata struct {
			CVEId string `json:"cveId"`
		} `json:"cveMetadata"`
		Containers struct {
			CNA struct {
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
			} `json:"cna"`
			ADP []struct {
				Metrics []struct {
					CVSSv3_1 struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"cvssV3_1"`
				} `json:"metrics"`
			} `json:"adp"`
		} `json:"containers"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&fullResp); err != nil {
		return CVEInfo{}, fmt.Errorf("декодирование JSON: %w", err)
	}

	// Извлекаем данные из вложенной структуры
	info := CVEInfo{
		ID:      fullResp.CVEMetadata.CVEId,
		Summary: "",
		CVSS:    0.0,
	}

	// Берём первое описание (обычно на английском)
	if len(fullResp.Containers.CNA.Descriptions) > 0 {
		info.Summary = fullResp.Containers.CNA.Descriptions[0].Value
	}

	// Обязательные поля проверяем до любых возвратов успеха:
	// ответ без cveId или без описания считается некорректным
	if info.ID == "" {
		return CVEInfo{}, fmt.Errorf("CVE %q не найден в базе данных", query)
	}
	if info.Summary == "" {
		return CVEInfo{}, fmt.Errorf("ответ для %q не содержит описания", query)
	}

	// Ищем CVSS в массиве метрик ADP
	for _, adp := range fullResp.Containers.ADP {
		for _, metric := range adp.Metrics {
			if metric.CVSSv3_1.BaseScore > 0 {
				info.CVSS = metric.CVSSv3_1.BaseScore
				return info, nil // Нашли первый валидный CVSS
			}
		}
	}

	return info, nil
}
