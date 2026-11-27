package services

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

var ErrStatusNotOK = errors.New("код ответа не OK")

type CWEService struct {
	client  HTTPDoer
	baseURL string
}

func NewCWEService(client HTTPDoer) *CWEService {
	return &CWEService{
		client:  client,
		baseURL: "https://cve.circl.lu/api/cwe/",
	}
}

func (s *CWEService) Search(query string) (CWEInfo, error) {
	req, err := http.NewRequest(http.MethodGet, s.baseURL+query, nil)
	if err != nil {
		return CWEInfo{}, fmt.Errorf("создание запроса: %w", err)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return CWEInfo{}, fmt.Errorf("сетевая ошибка: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return CWEInfo{}, fmt.Errorf("ошибка HTTP %d: %w", resp.StatusCode, ErrStatusNotOK)
	}

	var info CWEInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return CWEInfo{}, fmt.Errorf("декодирование JSON: %w", err)
	}

	if info.ID == "" {
		return CWEInfo{}, fmt.Errorf("CWE %q не найден в базе данных", query)
	}

	return info, nil
}
