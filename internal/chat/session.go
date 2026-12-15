package chat

import (
	"note-agent/internal/services"
)

// Session хранит историю диалога с моделью в памяти.
// Системный промпт не входит в историю и передаётся в каждом запросе.
type Session struct {
	systemPrompt string
	history      []services.LLMMessage // пары user/assistant после успешных обменов
}

func NewSession(systemPrompt string) *Session {
	return &Session{systemPrompt: systemPrompt}
}

// Messages собирает запрос к модели: system + сохранённая история + текущая реплика.
func (s *Session) Messages(userText string) []services.LLMMessage {
	msgs := make([]services.LLMMessage, 0, len(s.history)+2)
	msgs = append(msgs, services.LLMMessage{Role: "system", Content: s.systemPrompt})
	msgs = append(msgs, s.history...)
	msgs = append(msgs, services.LLMMessage{Role: "user", Content: userText})
	return msgs
}

// Ask отправляет реплику модели и добавляет обмен в историю
// только после получения корректного ответа. При сбое история не меняется.
func (s *Session) Ask(llm *services.LLMService, userText string) (string, error) {
	reply, err := llm.Complete(s.Messages(userText))
	if err != nil {
		return "", err
	}
	s.Append(userText, reply)
	return reply, nil
}

// Append добавляет пару user/assistant в историю.
func (s *Session) Append(userText, assistantText string) {
	s.history = append(s.history,
		services.LLMMessage{Role: "user", Content: userText},
		services.LLMMessage{Role: "assistant", Content: assistantText},
	)
}

// Clear очищает историю диалога, системный промпт сохраняется.
func (s *Session) Clear() {
	s.history = nil
}
