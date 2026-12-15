package chat

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"note-agent/internal/services"
)

// capturedRequest — то, что реально ушло в тело POST-запроса к API.
type capturedRequest struct {
	Model    string                `json:"model"`
	Messages []services.LLMMessage `json:"messages"`
}

const testSystemPrompt = "Ты — тестовый помощник."

type mockDoer struct {
	doFunc func(req *http.Request) (*http.Response, error)
}

func (m *mockDoer) Do(req *http.Request) (*http.Response, error) {
	return m.doFunc(req)
}

func chatReply(content string) *http.Response {
	body := `{"choices":[{"message":{"role":"assistant","content":"` + content + `"}}]}`
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func requestMessages(t *testing.T, req *http.Request) capturedRequest {
	t.Helper()
	var parsed struct {
		Model    string                `json:"model"`
		Messages []services.LLMMessage `json:"messages"`
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("чтение тела запроса: %v", err)
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("разбор тела запроса: %v", err)
	}
	return capturedRequest{Model: parsed.Model, Messages: parsed.Messages}
}

func newTestService(t *testing.T, capture *[]capturedRequest) *services.LLMService {
	doer := &mockDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			*capture = append(*capture, requestMessages(t, req))
			return chatReply("ответ модели"), nil
		},
	}
	return services.NewLLMService(doer, "https://api.example.com/v1", "test-model", "test-key")
}

func TestSession_Messages_FirstRequest(t *testing.T) {
	session := NewSession(testSystemPrompt)

	msgs := session.Messages("что такое XSS")

	if len(msgs) != 2 {
		t.Fatalf("ожидались 2 сообщения, получено %d", len(msgs))
	}
	if msgs[0].Role != "system" || msgs[0].Content != testSystemPrompt {
		t.Errorf("первым должно идти system-сообщение с промптом, получено: %+v", msgs[0])
	}
	if msgs[1].Role != "user" || msgs[1].Content != "что такое XSS" {
		t.Errorf("вторым должно идти user-сообщение, получено: %+v", msgs[1])
	}
}

func TestSession_Ask_SecondRequestContainsHistory(t *testing.T) {
	var sent []capturedRequest
	llm := newTestService(t, &sent)
	session := NewSession(testSystemPrompt)

	first, err := session.Ask(llm, "что такое XSS")
	if err != nil {
		t.Fatalf("первый обмен не удался: %v", err)
	}
	if first != "ответ модели" {
		t.Fatalf("текст ответа не извлечён: %q", first)
	}

	if _, err := session.Ask(llm, "а CWE-79 связан с ним?"); err != nil {
		t.Fatalf("второй обмен не удался: %v", err)
	}

	if len(sent) != 2 {
		t.Fatalf("ожидались 2 запроса, отправлено %d", len(sent))
	}
	if sent[1].Model != "test-model" {
		t.Errorf("в запросе не передана модель: %q", sent[1].Model)
	}
	want := []string{"system", "user", "assistant", "user"}
	if len(sent[1].Messages) != len(want) {
		t.Fatalf("во втором запросе ожидались %d сообщений, получено %d", len(want), len(sent[1].Messages))
	}
	for i, role := range want {
		if sent[1].Messages[i].Role != role {
			t.Errorf("сообщение %d: ожидалась роль %q, получена %q", i, role, sent[1].Messages[i].Role)
		}
	}
}

func TestSession_Clear_KeepsSystemPrompt(t *testing.T) {
	var sent []capturedRequest
	llm := newTestService(t, &sent)
	session := NewSession(testSystemPrompt)

	if _, err := session.Ask(llm, "первая реплика"); err != nil {
		t.Fatalf("обмен не удался: %v", err)
	}
	session.Clear()

	msgs := session.Messages("новая реплика")
	if len(msgs) != 2 {
		t.Fatalf("после очистки ожидались 2 сообщения, получено %d", len(msgs))
	}
	if msgs[0].Role != "system" || msgs[0].Content != testSystemPrompt {
		t.Errorf("после очистки system-промпт должен сохраняться, получено: %+v", msgs[0])
	}
	if msgs[1].Content != "новая реплика" {
		t.Errorf("ожидалась новая реплика, получено: %+v", msgs[1])
	}
}

func TestSession_Ask_ErrorKeepsHistory(t *testing.T) {
	var sent []capturedRequest
	llm := newTestService(t, &sent)
	session := NewSession(testSystemPrompt)

	if _, err := session.Ask(llm, "успешный обмен"); err != nil {
		t.Fatalf("первый обмен не удался: %v", err)
	}

	failing := services.NewLLMService(&mockDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("network down")
		},
	}, "https://api.example.com/v1", "test-model", "test-key")

	before := session.Messages("проверка")
	_, err := session.Ask(failing, "реплика при сбое")
	if err == nil || !strings.Contains(err.Error(), "сетевая ошибка") {
		t.Fatalf("ожидалась сетевая ошибка, получено: %v", err)
	}

	after := session.Messages("проверка")
	if len(before) != len(after) {
		t.Fatalf("история изменилась при сбое API: было %d сообщений, стало %d", len(before), len(after))
	}
	for i := range before {
		if before[i] != after[i] {
			t.Errorf("сообщение %d изменилось при сбое API", i)
		}
	}
}
