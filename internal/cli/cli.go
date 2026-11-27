package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"note-agent/internal/persister"
	"note-agent/internal/storage"
)

// dataFile -- путь к файлу состояния. Позже можно вынести
// в переменную окружения или флаг запуска.
const dataFile = "notes.json"

func Run() error {
	p := persister.NewInFilePersister(dataFile)
	kbase := storage.New()

	// Восстановление состояния при старте.
	snap, err := p.Load()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// Первый запуск: файла ещё нет -- начинаем с пустой базы. Это норма.
	case err != nil:
		// Файл есть, но не читается. Не стартуем с пустой базой:
		// первое же сохранение затёрло бы пользовательские данные.
		return fmt.Errorf("не удалось загрузить состояние из %s: %w", dataFile, err)
	default:
		// Пустой снимок Load возвращает только у пустого файла --
		// это первый запуск. Непустой JSON без next_id отвергается
		// ещё в Load, согласованность непустого снимка проверяет Restore.
		if len(snap.Notes) != 0 || snap.NextID != 0 {
			if err := kbase.Restore(snap.Notes, snap.NextID); err != nil {
				return fmt.Errorf("состояние в %s повреждено: %w", dataFile, err)
			}
		}
	}
	scanner := bufio.NewScanner(os.Stdin)

	fmt.Println("nedo-knowledge-agent — консольный прототип (ЛР3)")
	fmt.Println()
	fmt.Println("Введите help для списка команд.")
	fmt.Print("> ")

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		// Первое слово -- команда, остаток строки -- аргументы.
		fields := strings.Fields(line)
		command := strings.ToLower(fields[0])
		args := strings.TrimSpace(strings.TrimPrefix(line, fields[0]))

		switch command {
		case "add":
			if id, added := addNote(kbase, scanner); added {
				if err := saveState(kbase, p); err != nil {
					fmt.Println("Ошибка сохранения:", err)
				} else {
					// Подтверждение -- только после успешной записи в файл.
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
					// Подтверждение -- только после успешной записи в файл.
					fmt.Printf("Заметка #%d удалена.\n", id)
				}
			}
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

	// scanner.Scan() вернул false: ввод закрыт (Ctrl+D) либо ошибка чтения.
	// README обещает сохранение и при Ctrl+D: сохраняем так же, как при exit.
	if err := saveState(kbase, p); err != nil {
		return fmt.Errorf("не удалось сохранить состояние при выходе: %w", err)
	}
	return scanner.Err()
}

func saveState(kbase *storage.KnowledgeBase, p persister.Persister) error {
	return p.Save(persister.Snapshot{
		Notes:  kbase.List(),
		NextID: kbase.NextID(),
	})
}

// addNote добавляет заметку и возвращает её ID; второе значение --
// была ли заметка действительно добавлена.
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

// deleteNote удаляет заметку и возвращает её ID; второе значение --
// была ли заметка действительно удалена.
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
  add           — добавить заметку (тема, заголовок, текст, теги)
  list          — показать все заметки
  find <запрос> — найти заметки по теме, тегу или слову
  show <id>     — показать заметку целиком
  delete <id>   — удалить заметку по ID
  help          — справка
  exit          — выход (или Ctrl+D)`)
}
