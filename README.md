# MiniMail

Лёгкий автономный почтовый сервер (SMTP / Submission / SMTPS) на **C++20** для Windows и Linux с поддержкой **STARTTLS**, **DKIM**, **SRS0-пересылки**, защиты от брутфорса и встроенной веб-админкой с живыми логами (SSE).

## Возможности

- **Приём и отправка почты (Asio C++20 coroutines):**
  - `SMTP-IN` (порт `25`) — приём входящих писем с опциональным `STARTTLS` и защитой от Open Relay.
  - `SMTP-SUB` (порт `587`) — отправка от почтовых клиентов с обязательными `STARTTLS` и `AUTH PLAIN / LOGIN`.
  - `SMTPS` (порт `465`) — отправка с немедленным TLS (`Implicit TLS`) и обязательной авторизацией.
  - Автоматическая подстановка заголовков `Message-ID` и `Date` при отправке (RFC 6409).
- **Исходящая очередь (`SMTP-OUT`):**
  - Прямая доставка по MX-записям с `STARTTLS` + SNI, экранированием точек (RFC 5321) и экспоненциальными повторами при `4xx`.
  - Поддержка внешнего Smart Host / SMTP Relay (опционально).
  - Автоматическая генерация ключей и подпись исходящих писем **DKIM** (`rsa-sha256`, `relaxed/relaxed`).
  - Переписывание конвертного отправителя **SRS0** при автопересылке на внешние сервисы (Gmail и др.) с сохранением оригинальной DKIM-подписи отправителя.
- **Хранилище:**
  - Домены, ящики, очередь отправки и настройки — в **SQLite3**.
  - Входящие письма — в формате `.eml` (структура Maildir).
- **Безопасность:**
  - Хэширование паролей через PBKDF2-HMAC-SHA256 (OpenSSL).
  - Защита от `STARTTLS` command injection (RFC 3207).
  - Временный бан IP на портах `587`/`465` после 5 неудачных попыток `AUTH` за 10 минут (бан на 15 минут).
  - Авторизация в веб-админке по `HttpOnly; SameSite=Strict` cookie и rate-limiting логина.
- **Веб-админка (`webui/index.html`):**
  - Без внешних CDN и зависимостей, отдаётся встроенным HTTP-сервером `cpp-httplib` (по умолчанию только на `127.0.0.1:8080`).
  - Управление доменами, просмотр и копирование реальной `DKIM TXT`-записи, управление ящиками и пересылкой, контроль исходящей очереди (повтор/удаление), потоковые логи в реальном времени через **Server-Sent Events (SSE)**.
- **Работа как системный сервис:**
  - Нативная служба **Windows Service** (`MiniMailServer`) + инсталлятор **Inno Setup** с интеграцией `simple-acme` (Let's Encrypt).
  - Юнит **systemd** и сборка `.deb`-пакета через CPack для Ubuntu/Debian.

---

## Стек и зависимости

| Компонент | Технология |
| :--- | :--- |
| Язык | C++20 |
| Сетевой стек | Standalone Asio (C++20 coroutines) |
| Криптография и TLS | OpenSSL (`TLS 1.2` / `TLS 1.3`, `DKIM`, `PBKDF2`) |
| База данных | SQLite3 |
| Веб-сервер / API | `cpp-httplib`, `nlohmann/json` |
| Сборка | CMake 3.25+, Ninja, vcpkg (`vcpkg.json`) |

---

## Структура проекта

```text
.
├── CMakeLists.txt
├── CMakePresets.json
├── vcpkg.json
├── src/
│   ├── main.cpp                  # Точка входа, загрузка config.json и запуск сервисов
│   ├── core/
│   │   ├── config.hpp            # Чтение и автогенерация config.json
│   │   ├── crypto.hpp / .cpp     # PBKDF2, Base64, генерация self-signed TLS
│   │   ├── dkim_srs.hpp / .cpp   # Подпись DKIM (RSA-SHA256) и переписывание SRS0
│   │   ├── dns_mx.hpp / .cpp     # Поиск MX-записей (WinAPI DnsQuery / POSIX)
│   │   └── storage.hpp / .cpp    # SQLite3, Maildir (.eml), потоковые логи
│   ├── smtp/
│   │   ├── smtp_server.hpp / .cpp      # Inbound / Submission / SMTPS, AUTH, бан IP
│   │   └── outbound_worker.hpp / .cpp  # Фоновый воркер доставки и ретраев
│   ├── web/
│   │   └── web_admin.hpp / .cpp        # REST API, сессии, раздача статики и SSE
│   └── platform/
│       └── service_host.hpp / .cpp     # Windows Service (SCM) и консольный режим
├── webui/
│   └── index.html                # Автономный веб-интерфейс администратора
└── packaging/
    ├── windows/setup.iss         # Сценарий инсталлятора Inno Setup 6
    └── linux/minimail.service    # Юнит systemd для Ubuntu/Debian
```

---

## Сборка из исходников

### Требования

- **Windows:** Visual Studio 2022/2026 (C++20, CMake, Ninja), `vcpkg` (переменная среды `VCPKG_ROOT` или встроенный в VS vcpkg). Для сборки инсталлятора — Inno Setup 6.
- **Linux (Ubuntu/Debian):** GCC 12+ / Clang 15+, CMake 3.25+, Ninja, `vcpkg`.

### Windows (Debug и автономный Release Static)

Из **Developer PowerShell for VS**:

```powershell
# Отладочная сборка
cmake --preset win-x64-debug
cmake --build --preset win-x64-debug

# Автономный статический релиз (один minimaild.exe без внешних DLL и VC++ Redistributable)
cmake --preset win-x64-release-static
cmake --build --preset win-x64-release-static
```

В Visual Studio папку проекта можно открыть напрямую через **Open a local folder** — IDE подхватит `CMakePresets.json` и `vcpkg.json` автоматически.

### Ubuntu / Debian

```bash
cmake --preset linux-x64-release
cmake --build --preset linux-x64-release

# Сборка .deb-пакета
cd out/build/linux-x64-release
cpack -G DEB
```

---

## Конфигурация

Сервер ищет `config.json` в следующем порядке:
1. Путь, переданный через `--config <path>`.
2. `config.json` рядом с исполняемым файлом `minimaild`.
3. `<data_dir>/config.json` (создаётся автоматически при первом запуске).

Пути к `data_dir` по умолчанию:
- Консольный режим (`--console`): `./data`
- Служба Windows: `C:\ProgramData\MiniMail`
- Linux: `/var/lib/minimail`

### Пример `config.json`

```json
{
  "hostname": "mail.example.com",
  "data_dir": "",
  "dkim_selector": "s1",
  "ports": {
    "smtp": 25,
    "submission": 587,
    "smtps": 465
  },
  "web": {
    "bind_ip": "127.0.0.1",
    "port": 8080
  },
  "tls": {
    "cert_file": "C:/ProgramData/MiniMail/certs/mail.example.com-chain.pem",
    "key_file": "C:/ProgramData/MiniMail/certs/mail.example.com-key.pem"
  },
  "relay": {
    "host": "",
    "port": 587,
    "username": "",
    "password": ""
  }
}
```

### Аргументы командной строки

Любой параметр из `config.json` можно временно перекрыть флагами CLI:

| Флаг | Описание |
| :--- | :--- |
| `--console` | Запуск в консоли (вместо службы Windows), порты по умолчанию `2525 / 2587 / 2465` |
| `--config <path>` | Явный путь к `config.json` |
| `--hostname <fqdn>` | Имя почтового хоста (для баннера `220`, `EHLO` и `Message-ID`) |
| `--data <dir>` | Каталог базы данных, ключей и почты |
| `--smtp-port <port>` | Порт `SMTP-IN` (`25` / `2525`) |
| `--submission-port <port>` | Порт `Submission/STARTTLS` (`587` / `2587`, `0` — отключить) |
| `--smtps-port <port>` | Порт `SMTPS/ImplicitTLS` (`465` / `2465`, `0` — отключить) |
| `--web-ip <ip>` | Адрес веб-админки (рекомендуется `127.0.0.1` или внутренний LAN IP) |
| `--web-port <port>` | Порт веб-админки (по умолчанию `8080`) |
| `--cert <path>` / `--key <path>` | Пути к `fullchain.pem` и `privkey.pem` |
| `--dkim-selector <sel>` | Селектор DKIM (по умолчанию `s1`) |
| `--relay-host`, `--relay-port`, `--relay-user`, `--relay-pass` | Параметры внешнего SMTP Relay (Smart Host) |

---

## Быстрый старт (отладка)

```powershell
.\out\build\win-x64-debug\minimaild.exe --console --hostname mail.example.com
```

1. В режиме `--console` сервер автоматически создаст `data/config.json` и самоподписанный TLS-сертификат для локальных тестов.
2. Откройте `http://127.0.0.1:8080` и создайте учётную запись администратора (пароль от 8 символов).
3. Добавьте домен во вкладке **«Домены и DKIM»** и создайте почтовый ящик во вкладке **«Почтовые ящики»**.

---

## Настройка DNS для боевого домена

Для успешной доставки в Gmail и прохождения проверок `SPF / DKIM / DMARC` добавьте у регистратора домена следующие записи (замените `example.com` и `203.0.113.10` на ваши значения):

| Тип | Имя (хост) | Значение |
| :--- | :--- | :--- |
| `A` | `mail` | `203.0.113.10` |
| `MX` | `@` | `mail.example.com.` (приоритет `10`) |
| `TXT` (SPF) | `@` | `v=spf1 ip4:203.0.113.10 ~all` |
| `TXT` (DKIM) | `s1._domainkey` | Скопировать из веб-админки (**Домены и DKIM → DKIM / DNS**) |
| `TXT` (DMARC) | `_dmarc` | `v=DMARC1; p=none; rua=mailto:postmaster@example.com` |
| `PTR` (rDNS) | У провайдера (ISP) | `203.0.113.10` → `mail.example.com` |

На роутере пробросьте TCP-порты **`25`, `465`, `587`** (и **`80`** для автопродления Let's Encrypt) 1-в-1 на локальный IP сервера.

---

## Сборка дистрибутива Windows (Inno Setup)

1. Соберите статический релиз `win-x64-release-static`.
2. Скачайте портативный релиз [simple-acme](https://simple-acme.com/) (`win-x64.pluggable.zip`) и распакуйте его в `packaging/windows/acme/` (папка исключена из Git через `.gitignore`).
3. Скомпилируйте установщик:
   ```powershell
   & "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" "packaging\windows\setup.iss"
   ```
4. Готовый установщик появится в `dist/MiniMail-Setup-x64.exe`. Он автоматически регистрирует службу `MiniMailServer` с автовосстановлением, выставляет права ACL на `C:\ProgramData\MiniMail`, открывает порты в Брандмауэре Windows и добавляет ярлык для выпуска сертификата Let's Encrypt с автопродлением через Планировщик заданий.

---

## REST API веб-админки

Все эндпоинты `/api/*` (кроме `/api/auth/status|setup|login|logout`) защищены сессионной cookie `minimail_session`.

| Метод и путь | Назначение |
| :--- | :--- |
| `GET /api/auth/status` | Проверка первичной настройки и текущей сессии |
| `POST /api/auth/setup` / `login` / `logout` / `change-password` | Управление сессией и паролем администратора |
| `GET /api/status` | Метрики сервера (домены, ящики, принятые письма, предупреждение о `0.0.0.0`) |
| `GET / POST /api/domains` | Список и добавление доменов |
| `PATCH / DELETE /api/domains/:id` | Включение/отключение и удаление домена |
| `GET /api/domains/:domain/dkim` | Получение (и автогенерация) публичной `DKIM TXT`-записи |
| `GET / POST /api/mailboxes` | Список и создание почтовых ящиков |
| `PUT / DELETE /api/mailboxes/:id` | Обновление пароля/пересылки/SRS и удаление ящика |
| `GET /api/queue` | Последние 100 записей исходящей очереди |
| `POST /api/queue/:id/retry` / `DELETE /api/queue/:id` | Немедленный повтор или удаление задания из очереди |
| `GET /api/logs/stream` | Поток живых логов (Server-Sent Events) |

---

## Рекомендации по безопасности

- Не привязывайте веб-админку к `0.0.0.0` на публичных интерфейсах — используйте `127.0.0.1` (доступ через SSH-туннель/RDP) или изолированный LAN IP.
- Не храните `config.json`, `data/`, `*.pem`, `*.key` и `*.db` в Git-репозитории.
- Ограничивайте права на папку данных (`C:\ProgramData\MiniMail` или `/var/lib/minimail`) только для системной учётной записи службы и администраторов.
- На боевой машине не используйте системный VPN по умолчанию: асимметричная маршрутизация ломает входящий TCP на порту `25` и нарушает SPF при исходящей отправке.