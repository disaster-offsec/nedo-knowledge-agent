# nedo-knowledge-agent

**ИИ-агент для управления личной базой знаний по информационной безопасности.**

## Автор

**ФИО:** Никитин Платон Алексеевич  
**Группа:** М3О-348БВ-24

## Назначение агента

Агент помогает **накапливать, структурировать и искать** заметки по ИБ: инструменты, техники, CVE, лабы, CTF-райтапы. Пользователь **добавляет** записи **естественным языком**, агент **извлекает** смысл через LLM, **сохраняет** в структурированном виде и **находит** нужное по тегам, темам или ключевым словам.

Цель — **не потерять** знания, которые накапливаются годами, и **быстро** возвращаться к ним при подготовке к лабам, CTF или работе.

## Язык программирования

**Go** — выбран как основной язык автора, подходит для написания конкурентных сервисов, работы с сетью и интеграции с внешними API.

## Реализованные возможности

- **Добавление заметок** — ввод темы, заголовка, текста и тегов.
- **Просмотр всех заметок** — команда `list`.
- **Поиск** — по теме, заголовку, тексту или тегам (без учета регистра).
- **Просмотр заметки по ID** — команда `show`.
- **Удаление заметки по ID** — команда `delete`.
- **Сохранение состояния** — база восстанавливается после перезапуска приложения (ЛР3).
- **Справка** — команда `help`.

## Стек

- Go 1.21
- Стандартная библиотека (`bufio`, `fmt`, `os`, `strings`, `strconv`, `errors`, `encoding/json`, `io/fs`)

## Структура проекта

```text
note-agent/
├── internal/
│   ├── cli/         # cli.go — консольный интерфейс и обработка команд
│   ├── note/        # note.go — структура Note и парсинг тегов
│   ├── persister/   # persister.go — сохранение и восстановление состояния (JSON-файл)
│   └── storage/     # storage.go — база знаний в памяти (Add, List, Find, Get, Delete, Restore)
├── main.go          # точка входа
├── go.mod
└── README.md
```

Тесты лежат рядом с кодом: `internal/persister/persister_test.go`, `internal/storage/storage_test.go`.

## Хранение состояния

Состояние агента хранится в **JSON-файле** `notes.json` (в каталоге запуска). Формат — полный снимок базы: все заметки и счётчик `next_id`, поэтому после перезапуска нумерация ID продолжается без дублей:

```json
{
  "notes": [
    {"id": 1, "topic": "recon", "title": "nmap", "text": "определяет версии сервисов", "tags": ["net"]}
  ],
  "next_id": 2
}
```

**Момент сохранения:** после каждой операции, изменяющей базу (`add`, `delete`), а также при завершении работы (`exit` или Ctrl+D).

**Первый запуск:** если файла ещё нет, агент начинает с пустой базы. Пустой файл считается первым запуском. Если файл повреждён, приложение завершается с ошибкой, не затирая данные.

Хранилище оформлено отдельным пакетом `internal/persister`: интерфейс `Persister` и реализация `InFilePersister`. Консоль зависит только от интерфейса, поэтому файловое хранилище в будущем можно заменить, например, на PostgreSQL, не меняя остальной код.

## Сборка и запуск

1. Сборка:
   ```bash
   go build -o nedo-agent
   ```
2. Запуск:
   ```bash
   go run .
   ```
   Или запусти собранный бинарник:
   ```bash
   ./nedo-agent
   ```

## Использование

После запуска введите `help`, чтобы увидеть список команд.

Пример сессии 1:
```text
Введите help для списка команд.
> add
Тема (например recon, web, crypto) > recon
Заголовок > nmap -sV
Текст заметки > определяет версии сервисов
Теги через запятую (можно пропустить) > nmap, recon, enumeration
Заметка #1 сохранена.

> list
#1 [recon] nmap -sV (теги: nmap, recon, enumeration)
> find recon
#1 [recon] nmap -sV (теги: nmap, recon, enumeration)
> show 1
#1 [recon] nmap -sV
Текст: определяет версии сервисов
Теги: nmap, recon, enumeration

> exit
Завершение работы.
```

Пример сессии 2:
```text
Введите help для списка команд.
> sdf
Неизвестная команда "sdf". Введите help для списка команд.
> print
Неизвестная команда "print". Введите help для списка команд.
> find 1
По запросу "1" ничего не найдено.
> find 00
По запросу "00" ничего не найдено.
> add note1
Тема (например recon, web, crypto) > web
Заголовок > web is beautiful part of cybersec
Текст заметки > web
Теги через запятую (можно пропустить) > w,e,b
Заметка #1 сохранена.
> find 1
По запросу "1" ничего не найдено.
> find web
#1 [web] web is beautiful part of cybersec (теги: w, e, b)
> get web
Неизвестная команда "get". Введите help для списка команд.
> help
Доступные команды:
  add           — добавить заметку (тема, заголовок, текст, теги)
  list          — показать все заметки
  find <запрос> — найти заметки по теме, тегу или слову
  show <id>     — показать заметку целиком
  delete <id>   — удалить заметку по ID
  help          — справка
  exit          — выход (или Ctrl+D)
> list 1
#1 [web] web is beautiful part of cybersec (теги: w, e, b)
>
```

Пример сессии 3 (состояние переживает перезапуск):
```text
Запуск 1:
> add
Тема (например recon, web, crypto) > recon
Заголовок > nmap
Текст заметки > определяет версии сервисов
Теги через запятую (можно пропустить) > net
Заметка #1 сохранена.
> add
Тема (например recon, web, crypto) > web
Заголовок > sqli
Текст заметки > инъекции
Теги через запятую (можно пропустить) > web
Заметка #2 сохранена.
> delete 1
Заметка #1 удалена.
> exit
Завершение работы.

Запуск 2:
> list
#2 [web] sqli (теги: web)
> add
Тема (например recon, web, crypto) > crypto
Заголовок > aes
Текст заметки > симметричный шифр
Теги через запятую (можно пропустить) > crypto
Заметка #3 сохранена.
> exit
Завершение работы.
```

## Тесты и покрытие

Запуск тестов:
```bash
go test ./...
```

Покрытие операторов пакетов бизнес-логики и работы с хранилищем:
```bash
go test -coverpkg=./internal/note,./internal/storage,./internal/persister ./internal/... -coverprofile=coverage.out
go tool cover -func=coverage.out
```

Метрика — **покрытие операторов** (statements): значение `total: (statements)` в выводе `go tool cover -func`. Область отчёта — пакеты `internal/note`, `internal/storage`, `internal/persister` (заданы флагом `-coverpkg`); `main.go` и консольный интерфейс `internal/cli` в отчёт не входят.

Текущее покрытие операторов: **97.3%**.
```bash
?       note-agent/internal/cli [no test files]
        note-agent/internal/note                coverage: 0.0% of statements
ok      note-agent/internal/persister   0.639s  coverage: 35.1% of statements in ./internal/note, ./inter
nal/storage, ./internal/persister
ok      note-agent/internal/storage     0.621s  coverage: 62.2% of statements in ./internal/note, ./inter
nal/storage, ./internal/persister
note-agent/internal/note/note.go:15:            ParseTags               100.0%
note-agent/internal/persister/persister.go:25:  NewInFilePersister      100.0%
note-agent/internal/persister/persister.go:29:  Load                    100.0%
note-agent/internal/persister/persister.go:52:  Save                    87.5%
note-agent/internal/storage/storage.go:18:      New                     100.0%
note-agent/internal/storage/storage.go:22:      Add                     100.0%
note-agent/internal/storage/storage.go:35:      List                    100.0%
note-agent/internal/storage/storage.go:39:      Find                    100.0%
note-agent/internal/storage/storage.go:53:      Get                     100.0%
note-agent/internal/storage/storage.go:62:      Delete                  100.0%
note-agent/internal/storage/storage.go:72:      NextID                  100.0%
note-agent/internal/storage/storage.go:79:      Restore                 100.0%
note-agent/internal/storage/storage.go:93:      containsFold            100.0%
total:                                          (statements)            97.3%
```

## Линтер и форматтер

Форматтер — `gofmt`, линтер — `go vet` (стандартные инструменты Go, без дополнительных зависимостей):
```bash
gofmt -l .    # вывод должен быть пустым; исправить расхождения: gofmt -w .
go vet ./...  # должен пройти без замечаний
```

## TODO (планы по развитию)

- [ ] Интеграция с LLM для автоматического извлечения структуры из свободного текста.
- [x] Сохранение и загрузка базы в JSON (экспорт/импорт).
- [ ] Переход с хранения в памяти на **PostgreSQL**.
- [ ] Упаковка приложения в **Docker** (Dockerfile + docker-compose).
- [x] Добавление тестов (unit-тесты для `storage` и `note`).
- [ ] Реализация связей между заметками (например, CVE и техника).
- [ ] Переход на `testify`
- [ ] Graceful Shutdown
