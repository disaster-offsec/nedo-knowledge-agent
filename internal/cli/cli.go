package cli

import (
    "bufio"
    "fmt"
    "os"
    "strconv"
    "strings"

    "note-agent/internal/storage"
)

func Run() error {
    kbase := storage.New()
    scanner := bufio.NewScanner(os.Stdin)

    fmt.Println("nedo-knowledge-agent — консольный прототип (ЛР2)")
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
            addNote(kbase, scanner)
        case "list":
            listNotes(kbase)
        case "find":
            findNotes(kbase, scanner, args)
        case "show":
            showNote(kbase, args)
        case "help":
            printHelp()
        case "exit":
            fmt.Println("Завершение работы.")
            return nil
        default:
            fmt.Printf("Неизвестная команда %q. Введите help для списка команд.\n", command)
        }
    	fmt.Print("> ")
    }

    // scanner.Scan() вернул false: ввод закрыт (Ctrl+D) либо ошибка чтения.
    return scanner.Err()
}

func addNote(kbase *storage.KnowledgeBase, scanner *bufio.Scanner) {
    topic := readLine(scanner, "Тема (например recon, web, crypto)")
    if topic == "" {
        fmt.Println("Отменено: тема не может быть пустой.")
        return
    }
    title := readLine(scanner, "Заголовок")
    if title == "" {
        fmt.Println("Отменено: заголовок не может быть пустым.")
        return
    }
    text := readLine(scanner, "Текст заметки")
    tags := readLine(scanner, "Теги через запятую (можно пропустить)")

    note := kbase.Add(topic, title, text, tags)
    fmt.Printf("Заметка #%d сохранена.\n", note.ID)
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
  help          — справка
  exit          — выход (или Ctrl+D)`)
}
