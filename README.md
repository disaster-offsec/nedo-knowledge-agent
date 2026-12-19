# nedo-knowledge-agent

**ИИ-агент для управления личной базой знаний по информационной безопасности.**

## Автор

**ФИО:** Никитин Платон Алексеевич  
**Группа:** М3О-348БВ-24

## Назначение агента

Агент помогает **накапливать, структурировать и искать** заметки по ИБ: инструменты, техники, CVE, лабы, CTF-райтапы. Пользователь **добавляет** записи через консоль (тема, заголовок, текст, теги), LLM-помощник в режиме `chat` помогает их **формулировать** и объясняет уязвимости, агент **сохраняет** записи в структурированном виде и **находит** нужное по тегам, темам или ключевым словам.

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
- **Сетевое взаимодействие (ЛР4):** получение данных из внешних HTTPS API (CWE, CVE, GitHub Writeups) с таймаутом, проверкой TLS и обработкой ошибок.
- **Диалог с языковой моделью (ЛР5):** команда `chat` — режим диалога с LLM через API Chat Completions, с системным промптом под тему агента и памятью контекста.
- **Справка** — команда `help`.

## Стек

- Go 1.21
- Стандартная библиотека (`bufio`, `bytes`, `encoding/json`, `errors`, `fmt`, `io/fs`, `net/http`, `os`, `regexp`, `strconv`, `strings`, `time`)

## Структура проекта

```text
note-agent/
├── internal/
│   ├── chat/        # session.go — сессия диалога с LLM: системный промпт, история, очистка
│   ├── cli/         # cli.go — консольный интерфейс и обработка команд
│   ├── note/        # note.go — структура Note и парсинг тегов
│   ├── persister/   # persister.go — сохранение и восстановление состояния (JSON-файл)
│   ├── services/    # cve.go, cwe.go, writeup.go, llm.go, models.go — работа с внешним API (классификация уязвимостей, случаев, вывод информации по райтапам, диалог с моделью)
│   └── storage/     # storage.go — база знаний в памяти (Add, List, Find, Get, Delete, Restore)
├── main.go          # точка входа
├── go.mod
└── README.md
```

Тесты лежат рядом с кодом: `internal/persister/persister_test.go`, `internal/storage/storage_test.go`, `internal/services/services_test.go`, `internal/chat/session_test.go`.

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

Пример сессии 4 (работа с внешним API - ЛР4):
```bash
nedo-knowledge-agent — консольный прототип (ЛР5)

Введите help для списка команд.
> cwe
Введите ID CWE (например, 79 или CWE-79) > 79

[79] Improper Neutralization of Input During Web Page Generation
Описание: The product does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page that is served to other users.
> cwe
Введите ID CWE (например, 79 или CWE-79) >
Поиск отменён: пустой запрос.
> cwe 999999
Ошибка получения данных: ошибка HTTP 404: код ответа не OK
> cwe abc?review=1
Некорректный ID CWE: "abc?review=1". Ожидается 79 или CWE-79.
> cve 44228
Некорректный ID CVE: "44228". Ожидается вида CVE-2021-44228.
> cve CVE-2021-44228

[CVE-2021-44228] CVSS: 10.0
Описание: Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled. From log4j 2.15.0, this behavior has been disabled by default. From version 2.16.0 (along with 2.12.2, 2.12.3, and 2.3.1), this functionality has been completely removed. Note that this vulnerability is specific to log4j-core and does not affect log4net, log4cxx, or other Apache Logging Services projects.
> cve
Введите ID CVE (например, CVE-2021-44228) > CVE-9999-0000
Ошибка получения данных: CVE "CVE-9999-0000" не найден в базе данных
> writeup hackthebox

Найдено райтапов: 7
 1. hackthebox
    https://github.com/disaster-offsec/ctf-writeups/blob/main/hackthebox/README.md
 2. hackthebox
    https://github.com/disaster-offsec/ctf-writeups/blob/main/hackthebox/cohort/README.md
 3. hackthebox
    https://github.com/disaster-offsec/ctf-writeups/blob/main/hackthebox/dancing/README.md
 4. hackthebox
    https://github.com/disaster-offsec/ctf-writeups/blob/main/hackthebox/doubletake/README.md
 5. hackthebox
    https://github.com/disaster-offsec/ctf-writeups/blob/main/hackthebox/fawn/README.md
 6. hackthebox
    https://github.com/disaster-offsec/ctf-writeups/blob/main/hackthebox/meow/README.md
 7. hackthebox
    https://github.com/disaster-offsec/ctf-writeups/blob/main/hackthebox/two-million/README.md
> exit
Завершение работы.
```

## Сетевое взаимодействие (ЛР4)
Агент поддерживает команды для получения актуальных данных из внешних HTTPS API:
- `cwe <id>` — описание уязвимости через API `cve.circl.lu`.
- `cve <id>` — данные об эксплоите через API `cve.circl.lu` (с парсингом формата CVE JSON 5.1).
- `writeup <запрос>` — поиск CTF-райтапов в репозитории `disaster-offsec/ctf-writeups` через GitHub API.

**Особенности реализации:**
- Используется стандартный `http.Client` с жёстким таймаутом `10s`.
- Проверка TLS-сертификатов включена по умолчанию.
- Формат ID проверяется **до обращения к API** (CVE: `CVE-YYYY-NNNN…`, CWE: число или `CWE-<число>`), поэтому в URL попадают только цифры и дефисы; при неверном формате агент сообщает об ошибке без сетевого вызова — в том числе при вводе по приглашению.
- Перед парсингом JSON строго проверяется HTTP-статус `200 OK`.
- После декодирования ответа проверяются обязательные поля (у CVE — `cveId` и описание; у GitHub — наличие поля `tree`), чтобы отличить некорректный ответ от легитимного пустого результата.
- Сетевой слой полностью отделён от CLI через интерфейс `HTTPDoer`, что позволяет проводить модульное тестирование через подмену клиента (mock `HTTPDoer`) без реальных сетевых запросов.

**Пример сессии 5:**
```text
> cwe 79
[79] Improper Neutralization of Input During Web Page Generation
Описание: The product does not neutralize or incorrectly neutralizes user-controllable input...

> cve CVE-2021-44228
[CVE-2021-44228] CVSS: 10.0
Описание: Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features do not protect against attacker controlled LDAP...

> writeup picoctf
Найдено райтапов: 3
 1. picoctf-trainings: cookies
    https://github.com/disaster-offsec/ctf-writeups/blob/main/picoctf-trainings/web/easy/cookies/README.md
...
```

## Чат с языковой моделью (ЛР5)

Агент умеет вести диалог с LLM через API Chat Completions. Способ обращения к модели — отдельный режим по команде `chat`. Провайдер — любой с OpenAI-совместимым API; в этой работе использован **GigaChat** (Сбер): у него есть бесплатный тариф для физических лиц (freemium) и OpenAI-совместимый эндпоинт `https://api.giga.chat/v1`.

### Провайдер и настройки подключения (GigaChat)

1. Зарегистрируйся на `developers.sber.ru`, открой **GigaChat Studio** и создай проект *GigaChat API* — тариф для физических лиц бесплатный (freemium).
2. В настройках проекта скопируй **ключ авторизации** — длинную строку вида `eyJjdHkiOiJqd3Qi...`.
3. Скачай корневой сертификат **Russian Trusted Root CA** (НУЦ Минцифры): TLS-сертификаты GigaChat выпущены именно этим УЦ, которого нет в стандартных системных хранилищах. Сертификат доступен на Госуслугах, инструкция по установке — `developers.sber.ru/docs/ru/gigachat/certificates`.
4. Создай рядом с проектом файл `.env` (исключён из Git через `.gitignore`) и запиши в него настройки:

   ```bash
   export LLM_BASE_URL="https://api.giga.chat/v1"
   export LLM_MODEL="GigaChat-2"
   export LLM_API_KEY="ключ_авторизации_из_studio"
   export LLM_AUTH_URL="https://ngw.devices.sberbank.ru:9443/api/v2/oauth"
   export LLM_SCOPE="GIGACHAT_API_PERS"
   export LLM_TLS_CA="/путь/к/russiantrustedca.pem"
   ```

5. Перед запуском подгрузи настройки в окружение и запусти агента:

   ```bash
   source .env
   go run .
   ```

Имена переменных (агент читает только переменные окружения; файл `.env` — лишь удобное место их хранения):
- `LLM_BASE_URL` — базовый адрес API без пути `/chat/completions` (целевой адрес GigaChat — `https://api.giga.chat`; прежний `gigachat.devices.sberbank.ru` отключается 24.12.2026);
- `LLM_MODEL` — идентификатор модели (у GigaChat, например, `GigaChat-2`; список моделей для конкретного ключа отдаёт `GET <LLM_BASE_URL>/models`);
- `LLM_API_KEY` — для GigaChat здесь ключ авторизации, для провайдеров со статичными ключами — обычный API-ключ;
- `LLM_AUTH_URL` (необязательная) — OAuth-эндпоинт для обмена ключа на токен доступа. GigaChat работает именно так: ключ авторизации уходит на этот адрес с заголовком `Authorization: Basic` и заголовком `RqUID` (uuid v4), а в запросах к `/chat/completions` передаётся полученный `access_token`. Токен кешируется до истечения срока (у GigaChat — 30 минут) и обновляется автоматически;
- `LLM_SCOPE` (необязательная) — версия API для OAuth-обмена; по умолчанию `GIGACHAT_API_PERS` (физические лица);
- `LLM_TLS_CA` (необязательная) — путь к PEM-файлу корневого сертификата, который добавляется к системному пулу доверенных УЦ. Проверка TLS-сертификатов при этом остаётся включённой.

Если не задать `LLM_TLS_CA` (и не установить сертификат НУЦ Минцифры в системное хранилище), запрос к GigaChat завершится ошибкой `x509: certificate signed by unknown authority` — это ожидаемое поведение: агент не доверяет сертификату, который не может проверить.

Другие провайдеры с OpenAI-совместимым API подключаются без OAuth и без своего CA: OpenAI (`https://api.openai.com/v1`, модель `gpt-4o-mini`) или локальная модель без сети и без ключа через Ollama (`http://localhost:11434/v1`, например `gemma3:4b`; в `LLM_API_KEY` подойдёт любая непустая строка).

**Способ обращения:** отдельный режим по команде `chat` (указана в справке). Запрос — `POST` на `<LLM_BASE_URL>/chat/completions` с таймаутом `60s` (модель отвечает дольше обычных API). Авторизация — `Authorization: Bearer <токен_доступа>` (режим OAuth) или `Bearer <ключ>` (статичные ключи). Из ответа извлекается `choices[0].message.content` и выводится пользователю. Пустые реплики не отправляются. Возврат к основным командам — `/exit`.

**Системный промпт и контекст:** первым сообщением с ролью `system` в каждом запросе идёт промпт под тему агента (помощник по личной базе знаний по ИБ). Затем передаются сохранённые пары `user`/`assistant` в исходном порядке и текущая реплика с ролью `user`. История хранится в памяти пакета `internal/chat` и пополняется **только после успешного ответа модели** — при сбое API история не меняется.

**Управление контекстом:** команда `/clear` очищает историю диалога (системный промпт сохраняется и продолжает передаваться), `/exit` выходит из чата. Обе служебные команды обрабатываются локально, без запроса к API.

**Пример сессии 6:**
```text
> chat
Чат запущен. Введите /clear для очистки истории или /exit для выхода к командам агента.
chat> Объясни разницу между XSS и CSRF в двух предложениях.
XSS исполняет вредоносный скрипт в браузере жертвы, а CSRF заставляет браузер жертвы отправить запрос от её имени. От XSS защищает экранирование вывода и CSP, от CSRF — токены и SameSite-cookie.
chat> Сформулируй это как заголовок и текст заметки для моей базы.
Заголовок: XSS vs CSRF: суть и защита. Текст: XSS — исполнение скрипта в браузере жертвы...
chat> /clear
История чата очищена.
chat> /exit
Выход из чата.
>
```

Если переменные не заданы, при вводе `chat` агент сообщает о недостающих настройках и продолжает работу.

## Тесты и покрытие

Запуск тестов:
```bash
go test ./...
```

Покрытие операторов пакетов бизнес-логики и работы с хранилищем:
```bash
go test "-coverpkg=./internal/note,./internal/storage,./internal/persister,./internal/services,./internal/chat" ./internal/... -coverprofile="coverage.out"
go tool cover -func coverage.out
```

Метрика — **покрытие операторов** (statements): значение `total: (statements)` в выводе `go tool cover -func`. Область отчёта — пакеты `internal/note`, `internal/storage`, `internal/persister`, `internal/services`, `internal/chat` (заданы флагом `-coverpkg`); `main.go` и консольный интерфейс `internal/cli` в отчёт не входят.

Все тесты работают **без сети и реального ключа**: HTTP-слой каждого сервиса (включая LLM-клиент) подменяется mock-реализацией интерфейса `HTTPDoer`; тесты сессии чата проверяют состав сообщений и порядок ролей в запросе, содержимое второго запроса после успешного обмена, поведение при сбое API (история не меняется) и очистку истории с сохранением системного промпта. Тесты LLM-клиента дополнительно проверяют OAuth-обмен ключа на токен доступа (заголовки `Basic` и `RqUID`, `scope`, кеширование токена и обновление истёкшего) и сборку транспорта с дополнительным CA-сертификатом.

Текущее покрытие операторов: **93.1%**.
```text
note-agent/internal/chat/session.go:14:         NewSession              100.0%
note-agent/internal/chat/session.go:19:         Messages                100.0%
note-agent/internal/chat/session.go:29:         Ask                     100.0%
note-agent/internal/chat/session.go:39:         Append                  100.0%
note-agent/internal/chat/session.go:47:         Clear                   100.0%
note-agent/internal/note/note.go:15:            ParseTags               100.0%
note-agent/internal/persister/persister.go:26:  NewInFilePersister      100.0%
note-agent/internal/persister/persister.go:30:  Load                    100.0%
note-agent/internal/persister/persister.go:57:  Save                    80.0%
note-agent/internal/services/cve.go:14:         NewCVEService           100.0%
note-agent/internal/services/cve.go:21:         Search                  92.0%
note-agent/internal/services/cwe.go:17:         NewCWEService           100.0%
note-agent/internal/services/cwe.go:24:         Search                  93.3%
note-agent/internal/services/llm.go:49:         SetOAuth                100.0%
note-agent/internal/services/llm.go:56:         NewLLMService           100.0%
note-agent/internal/services/llm.go:68:         authorization           100.0%
note-agent/internal/services/llm.go:82:         refreshToken            83.3%
note-agent/internal/services/llm.go:131:        newRequestUID           83.3%
note-agent/internal/services/llm.go:142:        Complete                91.3%
note-agent/internal/services/tls_ca.go:15:      NewTransportWithCA      87.5%
note-agent/internal/services/writeup.go:23:     NewWriteupService       100.0%
note-agent/internal/services/writeup.go:31:     Search                  92.3%
note-agent/internal/storage/storage.go:18:      New                     100.0%
note-agent/internal/storage/storage.go:22:      Add                     100.0%
note-agent/internal/storage/storage.go:35:      List                    100.0%
note-agent/internal/storage/storage.go:39:      Find                    100.0%
note-agent/internal/storage/storage.go:53:      Get                     100.0%
note-agent/internal/storage/storage.go:62:      Delete                  100.0%
note-agent/internal/storage/storage.go:72:      NextID                  100.0%
note-agent/internal/storage/storage.go:79:      Restore                 100.0%
note-agent/internal/storage/storage.go:93:      containsFold            100.0%
total:                                          (statements)            93.1%
```

> Значение может отличаться в зависимости от версии Go: подсчёт операторов в разных версиях инструментария немного различается. Измерено на `go1.21.13`; на `go1.24` (ParrotOS в WSL) получается другое число.

## Линтер и форматтер

Форматтер — `gofmt`, линтер — `go vet` (стандартные инструменты Go, без дополнительных зависимостей):
```bash
gofmt -l .    # вывод должен быть пустым; исправить расхождения: gofmt -w .
go vet ./...  # должен пройти без замечаний
```

## TODO (планы по развитию)

- [x] Добавление тестов (unit-тесты для `storage` и `note`).
- [x] Сохранение и загрузка базы в JSON (экспорт/импорт).
- [ ] **Рефакторинг CLI:** выделение обработчиков команд в отдельные функции, устранение "вайбкодинга", улучшение читаемости и архитектуры кода.
- [ ] **Улучшение UX:** цветастый вывод (ANSI-цвета), форматирование таблиц и структурированное отображение данных для лучшей читаемости.
- [ ] Интеграция с LLM для автоматического извлечения структуры из свободного текста.
- [ ] Переход с хранения в памяти на **PostgreSQL**.
- [ ] Упаковка приложения в **Docker** (Dockerfile + docker-compose).
- [ ] Реализация связей между заметками (например, CVE и техника).
- [ ] Переход на `testify`
- [ ] Graceful Shutdown
