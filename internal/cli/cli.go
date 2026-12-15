package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"note-agent/internal/chat"
	"note-agent/internal/persister"
	"note-agent/internal/services"
	"note-agent/internal/storage"
)

const dataFile = "notes.json"

// Формат ID проверяется до вызова сервиса: в URL попадают только цифры и дефисы
var cveIDRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
var cweIDRe = regexp.MustCompile(`^(?:CWE-)?\d{1,5}$`)

// Системный промпт под тему агента: личная база знаний по ИБ
const systemPrompt = "Ты — встроенный помощник nedo-knowledge-agent, консольного агента для личной базы знаний по информационной безопасности. Отвечай кратко и по делу на русском языке. Помогай формулировать записи для базы: тему, заголовок, текст и теги; объясняй уязвимости, CVE/CWE, инструменты и техники; подсказывай, как структурировать заметки по CTF и лабораторным. Если не уверен в факте — честно скажи, не выдумывай."

func Run() error {
	p := persister.NewInFilePersister(dataFile)
	kbase := storage.New()
	httpClient := &http.Client{Timeout: 10 * time.Second}

	cweService := services.NewCWEService(httpClient)
	cveService := services.NewCVEService(httpClient)
	writeupService := services.NewWriteupService(httpClient)

	// Настройки чата вынесены в окружение: адрес API, модель и ключ
	llmBaseURL := os.Getenv("LLM_BASE_URL")
	llmModel := os.Getenv("LLM_MODEL")
	llmAPIKey := os.Getenv("LLM_API_KEY")
	llmClient := &http.Client{Timeout: 60 * time.Second}
	llmService := services.NewLLMService(llmClient, llmBaseURL, llmModel, llmAPIKey)

	// Часть провайдеров требует обменять ключ авторизации на кратковременный
	// токен доступа (GigaChat): задаются LLM_AUTH_URL и LLM_SCOPE.
	if authURL := os.Getenv("LLM_AUTH_URL"); authURL != "" {
		scope := os.Getenv("LLM_SCOPE")
		if scope == "" {
			scope = "GIGACHAT_API_PERS" // тариф для физических лиц
		}
		llmService.SetOAuth(authURL, scope)
	}

	// Сертификат провайдера может быть выпущен УЦ, которого нет в системном
	// доверенном хранилище (НУЦ Минцифры у GigaChat). LLM_TLS_CA указывает
	// путь к PEM-файлу корневого сертификата; проверка TLS остаётся включённой.
	var llmCAErr string
	if caPath := os.Getenv("LLM_TLS_CA"); caPath != "" {
		caPEM, err := os.ReadFile(caPath)
		if err == nil {
			var transport http.RoundTripper
			transport, err = services.NewTransportWithCA(caPEM)
			if err == nil {
				llmClient.Transport = transport
			}
		}
		if err != nil {
			llmCAErr = fmt.Sprintf("не удалось использовать LLM_TLS_CA (%s): %v", caPath, err)
		}
	}
	var chatSession *chat.Session

	snap, err := p.Load()
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("не удалось загрузить состояние из %s: %w", dataFile, err)
	default:
		if len(snap.Notes) != 0 || snap.NextID != 0 {
			if err := kbase.Restore(snap.Notes, snap.NextID); err != nil {
				return fmt.Errorf("состояние в %s повреждено: %w", dataFile, err)
			}
		}
	}
	scanner := bufio.NewScanner(os.Stdin)

	fmt.Println("nedo-knowledge-agent — консольный прототип (ЛР5)")
	fmt.Println()
	fmt.Println("Введите help для списка команд.")
	fmt.Print("> ")

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		command := strings.ToLower(fields[0])
		args := strings.TrimSpace(strings.TrimPrefix(line, fields[0]))

		switch command {
		case "add":
			if id, added := addNote(kbase, scanner); added {
				if err := saveState(kbase, p); err != nil {
					fmt.Println("Ошибка сохранения:", err)
				} else {
					fmt.Printf("Заметка #%d сохранена.\n", id)
				}
			}
		case "list":
			listNotes(kbase)
		case "find":
			findNotes(kbase, scanner, args)
		case "show":
			showNote(kbase, args)
		case "delete":
			if id, deleted := deleteNote(kbase, args); deleted {
				if err := saveState(kbase, p); err != nil {
					fmt.Println("Ошибка сохранения:", err)
				} else {
					fmt.Printf("Заметка #%d удалена.\n", id)
				}
			}
		case "cwe":
			query := args
			if query == "" {
				query = readLine(scanner, "Введите ID CWE (например, 79 или CWE-79)")
			}
			query = strings.TrimSpace(query)
			if query == "" {
				fmt.Println("Поиск отменён: пустой запрос.")
				fmt.Print("> ") // <-- ВАЖНО: возвращаем приглашение перед continue
				continue
			}
			if !cweIDRe.MatchString(strings.ToUpper(query)) {
				fmt.Printf("Некорректный ID CWE: %q. Ожидается 79 или CWE-79.\n", query)
				fmt.Print("> ")
				continue
			}
			info, err := cweService.Search(query)
			if err != nil {
				fmt.Printf("Ошибка получения данных: %v\n", err)
				fmt.Print("> ") // <-- ВАЖНО
				continue
			}
			fmt.Printf("\n[%s] %s\nОписание: %s\n", info.ID, info.Name, info.Description)

		case "cve":
			query := args
			if query == "" {
				query = readLine(scanner, "Введите ID CVE (например, CVE-2021-44228)")
			}
			query = strings.TrimSpace(query)
			if query == "" {
				fmt.Println("Поиск отменён: пустой запрос.")
				fmt.Print("> ") // <-- ВАЖНО
				continue
			}
			if !cveIDRe.MatchString(strings.ToUpper(query)) {
				fmt.Printf("Некорректный ID CVE: %q. Ожидается вида CVE-2021-44228.\n", query)
				fmt.Print("> ")
				continue
			}
			info, err := cveService.Search(query)
			if err != nil {
				fmt.Printf("Ошибка получения данных: %v\n", err)
				fmt.Print("> ") // <-- ВАЖНО
				continue
			}
			fmt.Printf("\n[%s] CVSS: %.1f\nОписание: %s\n", info.ID, info.CVSS, info.Summary)

		case "writeup":
			query := args
			if query == "" {
				query = readLine(scanner, "Введите название CTF или год (например, 2026 или pico)")
			}
			query = strings.TrimSpace(query)
			if query == "" {
				fmt.Println("Поиск отменён: пустой запрос.")
				fmt.Print("> ") // <-- ВАЖНО
				continue
			}
			writeups, err := writeupService.Search(query)
			if err != nil {
				fmt.Printf("Ошибка получения данных: %v\n", err)
				fmt.Print("> ") // <-- ВАЖНО
				continue
			}
			if len(writeups) == 0 {
				fmt.Printf("По запросу %q райтапы не найдены.\n", query)
				fmt.Print("> ") // <-- ВАЖНО
				continue
			}
			fmt.Printf("\nНайдено райтапов: %d\n", len(writeups))
			for i, w := range writeups {
				fmt.Printf("%2d. %s\n    %s\n", i+1, w.Title, w.URL)
			}

		case "chat":
			if llmCAErr != "" {
				fmt.Println("Чат недоступен:", llmCAErr)
				fmt.Print("> ")
				continue
			}
			if llmBaseURL == "" || llmModel == "" || llmAPIKey == "" {
				fmt.Println("Чат недоступен: задайте переменные окружения LLM_BASE_URL, LLM_MODEL и LLM_API_KEY.")
				fmt.Print("> ")
				continue
			}
			if chatSession == nil {
				chatSession = chat.NewSession(systemPrompt)
			}
			runChat(scanner, llmService, chatSession)

		case "help":
			printHelp()
		case "exit":
			if err := saveState(kbase, p); err != nil {
				return fmt.Errorf("не удалось сохранить состояние: %w", err)
			}
			fmt.Println("Завершение работы.")
			return nil
		default:
			fmt.Printf("Неизвестная команда %q. Введите help для списка команд.\n", command)
		}
		fmt.Print("> ")
	}

	if err := saveState(kbase, p); err != nil {
		return fmt.Errorf("не удалось сохранить состояние при выходе: %w", err)
	}
	return scanner.Err()
}

func runChat(scanner *bufio.Scanner, llm *services.LLMService, session *chat.Session) {
	fmt.Println("Чат запущен. Введите /clear для очистки истории или /exit для выхода к командам агента.")
	fmt.Print("chat> ")
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			fmt.Print("chat> ") // пустые реплики не отправляются
			continue
		}
		switch line {
		case "/exit":
			fmt.Println("Выход из чата.")
			return
		case "/clear":
			session.Clear()
			fmt.Println("История чата очищена.")
		default:
			reply, err := session.Ask(llm, line)
			if err != nil {
				fmt.Println("Ошибка чата:", err)
			} else {
				fmt.Println(reply)
			}
		}
		fmt.Print("chat> ")
	}
}

func saveState(kbase *storage.KnowledgeBase, p persister.Persister) error {
	return p.Save(persister.Snapshot{
		Notes:  kbase.List(),
		NextID: kbase.NextID(),
	})
}

func addNote(kbase *storage.KnowledgeBase, scanner *bufio.Scanner) (int, bool) {
	topic := readLine(scanner, "Тема (например recon, web, crypto)")
	if topic == "" {
		fmt.Println("Отменено: тема не может быть пустой.")
		return 0, false
	}
	title := readLine(scanner, "Заголовок")
	if title == "" {
		fmt.Println("Отменено: заголовок не может быть пустым.")
		return 0, false
	}
	text := readLine(scanner, "Текст заметки")
	tags := readLine(scanner, "Теги через запятую (можно пропустить)")

	note := kbase.Add(topic, title, text, tags)
	return note.ID, true
}

func listNotes(kbase *storage.KnowledgeBase) {
	notes := kbase.List()
	if len(notes) == 0 {
		fmt.Println("База пуста. Добавьте заметку командой add.")
		return
	}
	for _, n := range notes {
		fmt.Printf("#%d [%s] %s (теги: %s)\n", n.ID, n.Topic, n.Title, printTags(n.Tags))
	}
}

func findNotes(kbase *storage.KnowledgeBase, scanner *bufio.Scanner, args string) {
	query := args
	if query == "" {
		query = readLine(scanner, "Что искать")
	}
	if query == "" {
		fmt.Println("Поиск отменён: пустой запрос.")
		return
	}
	found := kbase.Find(query)
	if len(found) == 0 {
		fmt.Printf("По запросу %q ничего не найдено.\n", query)
		return
	}
	for _, n := range found {
		fmt.Printf("#%d [%s] %s (теги: %s)\n", n.ID, n.Topic, n.Title, printTags(n.Tags))
	}
}

func showNote(kbase *storage.KnowledgeBase, args string) {
	id, err := strconv.Atoi(args)
	if err != nil {
		fmt.Println("Укажите числовой ID заметки. Пример: show 1")
		return
	}
	note, err := kbase.Get(id)
	if err != nil {
		fmt.Println("Ошибка:", err)
		return
	}
	fmt.Printf("#%d [%s] %s\n", note.ID, note.Topic, note.Title)
	fmt.Println("Текст:", note.Text)
	fmt.Println("Теги:", printTags(note.Tags))
}

func deleteNote(kbase *storage.KnowledgeBase, args string) (int, bool) {
	id, err := strconv.Atoi(args)
	if err != nil {
		fmt.Println("Укажите числовой ID заметки. Пример: delete 1")
		return 0, false
	}
	if err := kbase.Delete(id); err != nil {
		fmt.Println("Ошибка:", err)
		return 0, false
	}
	return id, true
}

func readLine(scanner *bufio.Scanner, prompt string) string {
	fmt.Printf("%s > ", prompt)
	scanner.Scan()
	return strings.TrimSpace(scanner.Text())
}

func printTags(tags []string) string {
	if len(tags) == 0 {
		return "-"
	}
	return strings.Join(tags, ", ")
}

func printHelp() {
	fmt.Println(`Доступные команды:
  add             — добавить заметку
  list            — показать все заметки
  find <запрос>   — найти заметки
  show <id>       — показать заметку целиком
  delete <id>     — удалить заметку по ID
  cwe <id>        — получить описание уязвимости CWE (внешний API)
  cve <id>        — получить описание CVE (внешний API)
  writeup <запрос>— найти CTF райтапы на GitHub (внешний API)
  chat            — диалог с ИИ-моделью (нужны LLM_BASE_URL, LLM_MODEL, LLM_API_KEY)
  help            — справка
  exit            — выход`)
}
