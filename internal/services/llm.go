package services

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// LLMMessage — одно сообщение в диалоге с моделью (формат Chat Completions).
type LLMMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type llmRequest struct {
	Model    string       `json:"model"`
	Messages []LLMMessage `json:"messages"`
}

type llmResponse struct {
	Choices []struct {
		Message LLMMessage `json:"message"`
	} `json:"choices"`
}

type LLMService struct {
	client  HTTPDoer
	baseURL string
	model   string
	apiKey  string
}

// NewLLMService принимает адрес API без пути /chat/completions,
// например https://api.openai.com/v1.
func NewLLMService(client HTTPDoer, baseURL, model, apiKey string) *LLMService {
	return &LLMService{
		client:  client,
		baseURL: strings.TrimSuffix(baseURL, "/"),
		model:   model,
		apiKey:  apiKey,
	}
}

// Complete отправляет сообщения в Chat Completions и возвращает текст ответа модели.
func (s *LLMService) Complete(messages []LLMMessage) (string, error) {
	payload, err := json.Marshal(llmRequest{Model: s.model, Messages: messages})
	if err != nil {
		return "", fmt.Errorf("формирование запроса: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, s.baseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("создание запроса: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.apiKey)

	resp, err := s.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("сетевая ошибка: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ошибка HTTP %d: %w", resp.StatusCode, ErrStatusNotOK)
	}

	var parsed llmResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", fmt.Errorf("декодирование JSON: %w", err)
	}

	if len(parsed.Choices) == 0 || strings.TrimSpace(parsed.Choices[0].Message.Content) == "" {
		return "", fmt.Errorf("ответ не содержит текста")
	}

	return parsed.Choices[0].Message.Content, nil
}
