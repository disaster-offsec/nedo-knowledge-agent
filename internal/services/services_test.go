package services

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

type mockHTTPDoer struct {
	doFunc func(req *http.Request) (*http.Response, error)
}

func (m *mockHTTPDoer) Do(req *http.Request) (*http.Response, error) {
	return m.doFunc(req)
}

// --- CWE Tests ---
func TestCWEService_Search_Success(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodGet {
				t.Errorf("ожидался GET, получен %s", req.Method)
			}
			if req.URL.String() != "https://cve.circl.lu/api/cwe/79" {
				t.Errorf("неверный адрес запроса: %s", req.URL.String())
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"@ID": "CWE-79", "@Name": "XSS", "Description": "Cross-site scripting"}`)),
			}, nil
		},
	}
	svc := NewCWEService(mock)
	info, err := svc.Search("79")
	if err != nil {
		t.Fatalf("ожидался успех, получена ошибка: %v", err)
	}
	if info.ID != "CWE-79" {
		t.Fatalf("неверный ID: %s", info.ID)
	}
}

func TestCWEService_Search_NetworkError(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("network down")
		},
	}
	svc := NewCWEService(mock)
	_, err := svc.Search("79")
	if err == nil || !strings.Contains(err.Error(), "сетевая ошибка") {
		t.Fatalf("ожидалась сетевая ошибка, получено: %v", err)
	}
}

func TestCWEService_Search_HTTPErrors(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(strings.NewReader("Not Found")),
			}, nil
		},
	}
	svc := NewCWEService(mock)
	_, err := svc.Search("999")
	if err == nil || !errors.Is(err, ErrStatusNotOK) {
		t.Fatalf("ожидалась ErrStatusNotOK, получено: %v", err)
	}
}

func TestCWEService_Search_InvalidJSON(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{invalid json}`)),
			}, nil
		},
	}
	svc := NewCWEService(mock)
	_, err := svc.Search("79")
	if err == nil || !strings.Contains(err.Error(), "декодирование JSON") {
		t.Fatalf("ожидалась ошибка декодирования, получено: %v", err)
	}
}

// --- CVE Tests ---
func TestCVEService_Search_Success(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != "https://cve.circl.lu/api/cve/CVE-2021-44228" {
				t.Errorf("неверный адрес запроса: %s", req.URL.String())
			}
			// ИСПРАВЛЕНО: Mock теперь возвращает структуру, совместимую с парсером CVE 5.1 в cve.go
			jsonResp := `{
                                "cveMetadata": {"cveId": "CVE-2021-44228"},
                                "containers": {
                                        "cna": {
                                                "descriptions": [{"lang": "en", "value": "Log4Shell RCE vulnerability"}]
                                        },
                                        "adp": [{
                                                "metrics": [{"cvssV3_1": {"baseScore": 10.0}}]
                                        }]
                                }
                        }`
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(jsonResp)),
			}, nil
		},
	}
	svc := NewCVEService(mock)
	info, err := svc.Search("CVE-2021-44228")
	if err != nil {
		t.Fatalf("ожидался успех, получена ошибка: %v", err)
	}
	if info.ID != "CVE-2021-44228" || info.CVSS != 10.0 {
		t.Fatalf("неверные данные: %+v", info)
	}
}

func TestCVEService_Search_NetworkError(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("network down")
		},
	}
	svc := NewCVEService(mock)
	_, err := svc.Search("CVE-2021-44228")
	if err == nil || !strings.Contains(err.Error(), "сетевая ошибка") {
		t.Fatalf("ожидалась сетевая ошибка, получено: %v", err)
	}
}

func TestCVEService_Search_HTTPErrors(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Body:       io.NopCloser(strings.NewReader("Forbidden")),
			}, nil
		},
	}
	svc := NewCVEService(mock)
	_, err := svc.Search("CVE-2021-44228")
	if err == nil || !errors.Is(err, ErrStatusNotOK) {
		t.Fatalf("ожидалась ErrStatusNotOK, получено: %v", err)
	}
}

func TestCVEService_Search_InvalidJSON(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{invalid json}`)),
			}, nil
		},
	}
	svc := NewCVEService(mock)
	_, err := svc.Search("CVE-2021-44228")
	if err == nil || !strings.Contains(err.Error(), "декодирование JSON") {
		t.Fatalf("ожидалась ошибка декодирования, получено: %v", err)
	}
}

// --- Writeup Tests ---
func TestWriteupService_Search_Success(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			if req.Header.Get("User-Agent") != "nedo-knowledge-agent" {
				t.Error("отсутствует обязательный заголовок User-Agent")
			}
			jsonResp := `{
                                "tree": [
                                        {"path": "solarctf-2026/web/README.md", "type": "blob"},
                                        {"path": "tools", "type": "tree"}
                                ]
                        }`
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(jsonResp)),
			}, nil
		},
	}
	svc := NewWriteupService(mock)
	results, err := svc.Search("solarctf")
	if err != nil {
		t.Fatalf("ожидался успех, получена ошибка: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("ожидался 1 результат, получено: %d", len(results))
	}
	if results[0].Path != "solarctf-2026/web/README.md" {
		t.Fatalf("неверный путь: %s", results[0].Path)
	}
	if !strings.Contains(results[0].URL, "github.com/disaster-offsec/ctf-writeups/blob/main/") {
		t.Fatalf("неверный URL: %s", results[0].URL)
	}
}

func TestWriteupService_Search_NetworkError(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("network down")
		},
	}
	svc := NewWriteupService(mock)
	_, err := svc.Search("test")
	if err == nil || !strings.Contains(err.Error(), "сетевая ошибка") {
		t.Fatalf("ожидалась сетевая ошибка, получено: %v", err)
	}
}

func TestWriteupService_Search_HTTPErrors(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Body:       io.NopCloser(strings.NewReader("Forbidden")),
			}, nil
		},
	}
	svc := NewWriteupService(mock)
	_, err := svc.Search("test")
	if err == nil || !errors.Is(err, ErrStatusNotOK) {
		t.Fatalf("ожидалась ErrStatusNotOK, получено: %v", err)
	}
}

func TestWriteupService_Search_InvalidJSON(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{invalid json}`)),
			}, nil
		},
	}
	svc := NewWriteupService(mock)
	_, err := svc.Search("test")
	if err == nil || !strings.Contains(err.Error(), "декодирование JSON") {
		t.Fatalf("ожидалась ошибка декодирования, получено: %v", err)
	}
}

func TestCVEService_Search_NotFound(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			// API вернул 200 OK, но с пустым объектом
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{}`)),
			}, nil
		},
	}
	svc := NewCVEService(mock)
	_, err := svc.Search("CVE-9999-0000")
	if err == nil {
		t.Fatal("ожидалась ошибка 'не найден', получено nil")
	}
	if !strings.Contains(err.Error(), "не найден") {
		t.Errorf("ожидалась ошибка о том, что CVE не найден, получено: %v", err)
	}
}

func TestCWEService_Search_NotFound(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{}`)),
			}, nil
		},
	}
	svc := NewCWEService(mock)
	_, err := svc.Search("99999")
	if err == nil {
		t.Fatal("ожидалась ошибка 'не найден', получено nil")
	}
	if !strings.Contains(err.Error(), "не найден") {
		t.Errorf("ожидалась ошибка о том, что CWE не найден, получено: %v", err)
	}
}

func TestCVEService_Search_MissingCVEId(t *testing.T) {
	// 200 OK с метриками, но без cveId: проверка обязательных полей
	// должна сработать ДО возврата успеха с CVSS
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"containers":{"adp":[{"metrics":[{"cvssV3_1":{"baseScore":9.8}}]}]}}`)),
			}, nil
		},
	}
	svc := NewCVEService(mock)
	_, err := svc.Search("CVE-2021-44228")
	if err == nil {
		t.Fatal("ожидалась ошибка из-за отсутствия cveId, получено nil")
	}
	if !strings.Contains(err.Error(), "не найден") {
		t.Errorf("ожидалась ошибка про отсутствие cveId, получено: %v", err)
	}
}

func TestCVEService_Search_MissingDescription(t *testing.T) {
	// 200 OK с cveId, но без описаний: ответ некорректный
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"cveMetadata":{"cveId":"CVE-2021-44228"}}`)),
			}, nil
		},
	}
	svc := NewCVEService(mock)
	_, err := svc.Search("CVE-2021-44228")
	if err == nil {
		t.Fatal("ожидалась ошибка из-за отсутствия описания, получено nil")
	}
	if !strings.Contains(err.Error(), "не содержит описания") {
		t.Errorf("ожидалась ошибка про отсутствие описания, получено: %v", err)
	}
}

func TestWriteupService_Search_EmptyTree(t *testing.T) {
	// "tree": [] — корректное пустое дерево: это НЕ ошибка
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"tree": []}`)),
			}, nil
		},
	}
	svc := NewWriteupService(mock)
	results, err := svc.Search("solarctf")
	if err != nil {
		t.Fatalf("пустое дерево не должно давать ошибку, получено: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("ожидалось 0 результатов, получено: %d", len(results))
	}
}

func TestWriteupService_Search_MissingTree(t *testing.T) {
	// {} — поле tree отсутствует: некорректный ответ, а не пустой результат
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{}`)),
			}, nil
		},
	}
	svc := NewWriteupService(mock)
	_, err := svc.Search("solarctf")
	if err == nil {
		t.Fatal("ожидалась ошибка из-за отсутствия поля tree, получено nil")
	}
	if !strings.Contains(err.Error(), "некорректный ответ") {
		t.Errorf("ожидалась ошибка про некорректный ответ, получено: %v", err)
	}
}

// --- LLM Tests ---
func TestLLMService_Complete_Success(t *testing.T) {
	var reqURL, auth, contentType string
	var bodyBytes []byte
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			reqURL = req.URL.String()
			auth = req.Header.Get("Authorization")
			contentType = req.Header.Get("Content-Type")
			bodyBytes, _ = io.ReadAll(req.Body)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"choices":[{"message":{"role":"assistant","content":"Log4Shell — это RCE в Apache Log4j2"}}]}`)),
			}, nil
		},
	}
	svc := NewLLMService(mock, "https://api.example.com/v1/", "test-model", "test-key")

	reply, err := svc.Complete([]LLMMessage{
		{Role: "system", Content: "промпт"},
		{Role: "user", Content: "что такое log4shell"},
	})
	if err != nil {
		t.Fatalf("ожидался успех, получена ошибка: %v", err)
	}
	if reply != "Log4Shell — это RCE в Apache Log4j2" {
		t.Fatalf("текст ответа не извлечён: %q", reply)
	}
	if reqURL != "https://api.example.com/v1/chat/completions" {
		t.Errorf("неверный адрес запроса: %s", reqURL)
	}
	if auth != "Bearer test-key" {
		t.Errorf("неверный заголовок Authorization: %q", auth)
	}
	if contentType != "application/json" {
		t.Errorf("неверный Content-Type: %q", contentType)
	}
	if !strings.Contains(string(bodyBytes), `"model":"test-model"`) {
		t.Errorf("в теле запроса не передана модель: %s", bodyBytes)
	}
	if !strings.Contains(string(bodyBytes), `"role":"system"`) || !strings.Contains(string(bodyBytes), `"role":"user"`) {
		t.Errorf("в теле запроса не переданы сообщения: %s", bodyBytes)
	}
}

func TestLLMService_Complete_NetworkError(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("network down")
		},
	}
	svc := NewLLMService(mock, "https://api.example.com/v1", "test-model", "test-key")
	_, err := svc.Complete([]LLMMessage{{Role: "user", Content: "привет"}})
	if err == nil || !strings.Contains(err.Error(), "сетевая ошибка") {
		t.Fatalf("ожидалась сетевая ошибка, получено: %v", err)
	}
}

func TestLLMService_Complete_HTTPError(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Body:       io.NopCloser(strings.NewReader("Unauthorized")),
			}, nil
		},
	}
	svc := NewLLMService(mock, "https://api.example.com/v1", "test-model", "test-key")
	_, err := svc.Complete([]LLMMessage{{Role: "user", Content: "привет"}})
	if err == nil || !errors.Is(err, ErrStatusNotOK) {
		t.Fatalf("ожидалась ErrStatusNotOK, получено: %v", err)
	}
}

func TestLLMService_Complete_InvalidJSON(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{invalid json}`)),
			}, nil
		},
	}
	svc := NewLLMService(mock, "https://api.example.com/v1", "test-model", "test-key")
	_, err := svc.Complete([]LLMMessage{{Role: "user", Content: "привет"}})
	if err == nil || !strings.Contains(err.Error(), "декодирование JSON") {
		t.Fatalf("ожидалась ошибка декодирования, получено: %v", err)
	}
}

func TestLLMService_Complete_NoText(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			// 200 OK, но choices пустой: текста для вывода нет
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"choices":[]}`)),
			}, nil
		},
	}
	svc := NewLLMService(mock, "https://api.example.com/v1", "test-model", "test-key")
	_, err := svc.Complete([]LLMMessage{{Role: "user", Content: "привет"}})
	if err == nil || !strings.Contains(err.Error(), "не содержит текста") {
		t.Fatalf("ожидалась ошибка про отсутствие текста, получено: %v", err)
	}
}

// --- LLM OAuth (GigaChat) Tests ---

// testCAPEM — корневой CA, сгенерированный для тестов (не является боевым).
const testCAPEM = `-----BEGIN CERTIFICATE-----
MIIDDzCCAfegAwIBAgIUQtQsbauyn1Hmf1yIbP+9IaqqU9EwDQYJKoZIhvcNAQEL
BQAwFzEVMBMGA1UEAwwMbmVkby10ZXN0LWNhMB4XDTI2MTIxNTE3MzIzMFoXDTM2
MTIxMjE3MzIzMFowFzEVMBMGA1UEAwwMbmVkby10ZXN0LWNhMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAn0tvLJ0jihcUc2O8vSR7bjYxzcYe9MxEKXRG
97ubf2outEjpIByLjg1jgo1mllugqt864fQ5D2wPafmv4weeqtueqah3tmDihtk2
EV/fM0RhvGQThKgVPjuIlrDWaw7yEQAk3thJyMUFMax+qHRQz+Fs7htjNWnKksYM
bdqCI/bUmIAsz3WW3D89YAbzTvXw53Vm3BUhxJIHJuNICQvlAGyY8QZOb3Rd5FDa
Ah8s8oEg5fnskLudelAopH25Kdmy5Y+IQrJqb38Kadkjp3gRytMPU7JOAQ62cJ4+
GcUYVrSFsKMIfGKn7EKJRg/xpO2oNf2Fuj4RlE78TeLbkK2zJwIDAQABo1MwUTAd
BgNVHQ4EFgQUbFV9zJcp7oS69IRfnN+VCjWqFkUwHwYDVR0jBBgwFoAUbFV9zJcp
7oS69IRfnN+VCjWqFkUwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOC
AQEAmInkxp80k1s2UbRosDWePss5wMxOn6nI+JgGgdfy0cuN7efLagKJ0JiRSsgo
kA+TAGP7eeNOTdXgrFih0nPUd3R8ASlBeqYglFFW3/faGCAgX8LQk152qCxrfjcD
GcfZUoU0+gJD/DL7dcj0AGn5zH9IAJvnfoggT6mG7gv521vh/nX5K8MsiapT7A4J
RFJCVXQbvpF1n/9GuGC7wC/jdz7oX8XgEAG720Cmr1Bu1+iCw/ZRgYpyA/DftfG4
9FGDjH9Hy6G+kmYDqCqoJKvFfC/gxVLOma5rsK0akAVtRQLwpMFATmFzJb9muaKo
iqi9AQEfz0Z7iK5ii0x2NIRYjg==
-----END CERTIFICATE-----`

func TestLLMService_Complete_OAuthTokenFlow(t *testing.T) {
	var oauthAuth, oauthRqUID, oauthBody, chatAuth string
	var oauthCalls, chatCalls int
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/oauth") {
				oauthCalls++
				oauthAuth = req.Header.Get("Authorization")
				oauthRqUID = req.Header.Get("RqUID")
				body, _ := io.ReadAll(req.Body)
				oauthBody = string(body)
				expires := time.Now().Add(30 * time.Minute).Unix()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(fmt.Sprintf(`{"access_token":"tok-123","expires_at":%d}`, expires))),
				}, nil
			}
			chatCalls++
			chatAuth = req.Header.Get("Authorization")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"choices":[{"message":{"role":"assistant","content":"ответ модели"}}]}`)),
			}, nil
		},
	}
	svc := NewLLMService(mock, "https://api.example.com/v1", "test-model", "test-key")
	svc.SetOAuth("https://auth.example.com/oauth", "GIGACHAT_API_PERS")

	reply, err := svc.Complete([]LLMMessage{{Role: "user", Content: "привет"}})
	if err != nil {
		t.Fatalf("ожидался успех, получена ошибка: %v", err)
	}
	if reply != "ответ модели" {
		t.Fatalf("текст ответа не извлечён: %q", reply)
	}
	if oauthCalls != 1 || chatCalls != 1 {
		t.Fatalf("ожидались 1 OAuth-запрос и 1 запрос чата, получено %d и %d", oauthCalls, chatCalls)
	}
	if oauthAuth != "Basic test-key" {
		t.Errorf("ключ должен уходить как Basic на OAuth-эндпоинт, получено: %q", oauthAuth)
	}
	if oauthRqUID == "" {
		t.Error("отсутствует обязательный заголовок RqUID")
	}
	if !strings.Contains(oauthBody, "scope=GIGACHAT_API_PERS") {
		t.Errorf("в OAuth-запросе не передан scope: %q", oauthBody)
	}
	if chatAuth != "Bearer tok-123" {
		t.Errorf("в запрос чата должен уходить токен доступа, получено: %q", chatAuth)
	}
}

func TestLLMService_Complete_OAuthTokenReused(t *testing.T) {
	var oauthCalls int
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/oauth") {
				oauthCalls++
				expires := time.Now().Add(30 * time.Minute).Unix()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(fmt.Sprintf(`{"access_token":"tok-123","expires_at":%d}`, expires))),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"choices":[{"message":{"role":"assistant","content":"ответ"}}]}`)),
			}, nil
		},
	}
	svc := NewLLMService(mock, "https://api.example.com/v1", "test-model", "test-key")
	svc.SetOAuth("https://auth.example.com/oauth", "GIGACHAT_API_PERS")

	for i := 0; i < 3; i++ {
		if _, err := svc.Complete([]LLMMessage{{Role: "user", Content: "привет"}}); err != nil {
			t.Fatalf("обмен %d не удался: %v", i+1, err)
		}
	}
	if oauthCalls != 1 {
		t.Fatalf("токен должен кешироваться: ожидался 1 OAuth-запрос, получено %d", oauthCalls)
	}
}

func TestLLMService_Complete_OAuthExpiredTokenRefreshed(t *testing.T) {
	var oauthCalls int
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/oauth") {
				oauthCalls++
				expires := time.Now().Add(30 * time.Minute).Unix()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(fmt.Sprintf(`{"access_token":"tok-fresh","expires_at":%d}`, expires))),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"choices":[{"message":{"role":"assistant","content":"ответ"}}]}`)),
			}, nil
		},
	}
	svc := NewLLMService(mock, "https://api.example.com/v1", "test-model", "test-key")
	svc.SetOAuth("https://auth.example.com/oauth", "GIGACHAT_API_PERS")
	// Белый ящик: имитируем кешированный токен, срок которого истёк
	svc.accessToken = "tok-stale"
	svc.tokenExpiresAt = time.Now().Add(-time.Minute)

	_, err := svc.Complete([]LLMMessage{{Role: "user", Content: "привет"}})
	if err != nil {
		t.Fatalf("ожидался успех, получена ошибка: %v", err)
	}
	if oauthCalls != 1 {
		t.Fatalf("истёкший токен должен обновляться: OAuth-запросов %d", oauthCalls)
	}
	if svc.accessToken != "tok-fresh" {
		t.Fatalf("новый токен не закеширован: %q", svc.accessToken)
	}
}

func TestLLMService_Complete_OAuthTokenExpiryMilliseconds(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/oauth") {
				// GigaChat возвращает expires_at в миллисекундах (13 знаков).
				expires := time.Now().Add(30 * time.Minute).UnixMilli()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(fmt.Sprintf(`{"access_token":"tok-ms","expires_at":%d}`, expires))),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"choices":[{"message":{"role":"assistant","content":"ответ"}}]}`)),
			}, nil
		},
	}
	svc := NewLLMService(mock, "https://api.example.com/v1", "test-model", "test-key")
	svc.SetOAuth("https://auth.example.com/oauth", "GIGACHAT_API_PERS")

	if _, err := svc.Complete([]LLMMessage{{Role: "user", Content: "привет"}}); err != nil {
		t.Fatalf("ожидался успех, получена ошибка: %v", err)
	}
	if left := time.Until(svc.tokenExpiresAt); left < 29*time.Minute {
		t.Fatalf("expires_at в миллисекундах должен трактоваться как мс: срок кеша истекает через %v", left)
	}
}

func TestLLMService_Complete_OAuthEndpointError(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Body:       io.NopCloser(strings.NewReader("Unauthorized")),
			}, nil
		},
	}
	svc := NewLLMService(mock, "https://api.example.com/v1", "test-model", "bad-key")
	svc.SetOAuth("https://auth.example.com/oauth", "GIGACHAT_API_PERS")

	_, err := svc.Complete([]LLMMessage{{Role: "user", Content: "привет"}})
	if err == nil || !strings.Contains(err.Error(), "получение токена доступа") {
		t.Fatalf("ожидалась ошибка получения токена, получено: %v", err)
	}
}

func TestLLMService_Complete_OAuthNoTokenInResponse(t *testing.T) {
	mock := &mockHTTPDoer{
		doFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{}`)),
			}, nil
		},
	}
	svc := NewLLMService(mock, "https://api.example.com/v1", "test-model", "test-key")
	svc.SetOAuth("https://auth.example.com/oauth", "GIGACHAT_API_PERS")

	_, err := svc.Complete([]LLMMessage{{Role: "user", Content: "привет"}})
	if err == nil || !strings.Contains(err.Error(), "не содержит access_token") {
		t.Fatalf("ожидалась ошибка про отсутствующий токен, получено: %v", err)
	}
}

func TestNewRequestUID_Format(t *testing.T) {
	uid := newRequestUID()
	re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !re.MatchString(uid) {
		t.Fatalf("RqUID не соответствует формату uuid v4: %q", uid)
	}
}

// --- CA transport Tests ---
func TestNewTransportWithCA_ValidPEM(t *testing.T) {
	transport, err := NewTransportWithCA([]byte(testCAPEM))
	if err != nil {
		t.Fatalf("корректный PEM не должен давать ошибку: %v", err)
	}
	if transport == nil {
		t.Fatal("транспорт не создан")
	}
}

func TestNewTransportWithCA_InvalidPEM(t *testing.T) {
	_, err := NewTransportWithCA([]byte("это не сертификат"))
	if err == nil {
		t.Fatal("ожидалась ошибка для некорректного PEM")
	}
	if !strings.Contains(err.Error(), "PEM") {
		t.Fatalf("ожидалась ошибка разбора PEM, получено: %v", err)
	}
}
