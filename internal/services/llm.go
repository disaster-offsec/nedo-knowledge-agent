package services

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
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

	// Режим OAuth (GigaChat): ключ авторизации обменивается на токен доступа.
	// Если authURL пуст, ключ передаётся напрямую, как у OpenAI/Ollama.
	authURL        string
	scope          string
	accessToken    string
	tokenExpiresAt time.Time
}

// SetOAuth включает обмен ключа авторизации на токен доступа (GigaChat):
// ключ уходит в authURL с заголовком Authorization: Basic и заголовком RqUID,
// ответ содержит access_token и срок его действия.
func (s *LLMService) SetOAuth(authURL, scope string) {
	s.authURL = strings.TrimSuffix(authURL, "/")
	s.scope = scope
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

// authorization возвращает значение заголовка Authorization для запроса к
// /chat/completions. В режиме OAuth это токен доступа, который обновляется
// по истечении срока; без OAuth — сам ключ (провайдеры со статичными ключами).
func (s *LLMService) authorization() (string, error) {
	if s.authURL == "" {
		return "Bearer " + s.apiKey, nil
	}
	if s.accessToken == "" || time.Now().After(s.tokenExpiresAt.Add(-30*time.Second)) {
		if err := s.refreshToken(); err != nil {
			return "", err
		}
	}
	return "Bearer " + s.accessToken, nil
}

// refreshToken запрашивает новый access_token на OAuth-эндпоинте провайдера
// и кеширует его до момента истечения.
func (s *LLMService) refreshToken() error {
	req, err := http.NewRequest(http.MethodPost, s.authURL, strings.NewReader("scope="+url.QueryEscape(s.scope)))
	if err != nil {
		return fmt.Errorf("создание запроса токена: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("RqUID", newRequestUID())
	req.Header.Set("Authorization", "Basic "+s.apiKey)

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("сетевая ошибка: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ошибка HTTP %d: %w", resp.StatusCode, ErrStatusNotOK)
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresAt   int64  `json:"expires_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return fmt.Errorf("декодирование JSON токена: %w", err)
	}
	if parsed.AccessToken == "" {
		return errors.New("ответ OAuth не содержит access_token")
	}

	s.accessToken = parsed.AccessToken
	switch {
	case parsed.ExpiresAt > 1e12:
		// GigaChat отдаёт срок действия в миллисекундах (13 знаков);
		// в секундах такие значения невозможны: 1e12 с — это год 33658.
		s.tokenExpiresAt = time.UnixMilli(parsed.ExpiresAt)
	case parsed.ExpiresAt > 0:
		// Провайдеры, сообщающие срок в секундах.
		s.tokenExpiresAt = time.Unix(parsed.ExpiresAt, 0)
	default:
		// Срок не сообщён — считаем, что токен живёт 30 минут.
		s.tokenExpiresAt = time.Now().Add(30 * time.Minute)
	}
	return nil
}

// newRequestUID генерирует uuid v4 для обязательного заголовка RqUID
// OAuth-эндпоинта GigaChat. Без сторонних зависимостей.
func newRequestUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%032x", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40 // версия 4
	b[8] = (b[8] & 0x3f) | 0x80 // вариант RFC 4122
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Complete отправляет сообщения в Chat Completions и возвращает текст ответа модели.
func (s *LLMService) Complete(messages []LLMMessage) (string, error) {
	auth, err := s.authorization()
	if err != nil {
		return "", fmt.Errorf("получение токена доступа: %w", err)
	}

	payload, err := json.Marshal(llmRequest{Model: s.model, Messages: messages})
	if err != nil {
		return "", fmt.Errorf("формирование запроса: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, s.baseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("создание запроса: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", auth)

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
