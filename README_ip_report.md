# ip_report.py — локальный генератор отчёта о геолокации IP-адресов

Скрипт читает текстовый файл со списком IP-адресов и количества подключений, определяет
геолокацию/ASN/PTR, проверяет PTR через FCrDNS, при необходимости смотрит возраст домена
по RDAP, формирует отчёт в DOCX, XLSX, CSV и TXT и (опционально) отправляет файлы отчёта
по электронной почте через SMTP.

## Файлы

- `ip_report.py` — сам скрипт.
- `requirements_ip_report.txt` — зависимости Python.
- Результаты запуска помещаются в каталог, указанный через `-o`.

## Установка и запуск в виртуальном окружении (venv)

Скрипт нужно запускать из отдельного виртуального окружения, а не из системного Python:
это исключает конфликт версий пакетов с системным менеджером пакетов. Нужен Python 3.10+.

### Windows (PowerShell)

```powershell
cd D:\WORK\Harness
py -3 -m venv .venv-ip-report
.\.venv-ip-report\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements_ip_report.txt
python ip_report.py ip.txt -o report
```

Если PowerShell запрещает запуск `Activate.ps1`, разрешите его только для текущего сеанса:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv-ip-report\Scripts\Activate.ps1
```

Можно не активировать окружение и вызывать его Python напрямую — это удобно для
планировщика задач и CI:

```powershell
.\.venv-ip-report\Scripts\python.exe -m pip install -r requirements_ip_report.txt
.\.venv-ip-report\Scripts\python.exe ip_report.py ip.txt -o report
```

### Linux / macOS

```bash
python3 -m venv .venv-ip-report
source .venv-ip-report/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements_ip_report.txt
python ip_report.py ip.txt -o report
```

Без активации: `.venv-ip-report/bin/python ip_report.py ip.txt -o report`.

После активации в приглашении появится `(.venv-ip-report)`. Все примеры команд ниже
приведены для активированного venv; если активация не используется, замените `python`
на `.\.venv-ip-report\Scripts\python.exe` (Windows) или `.venv-ip-report/bin/python`
(Linux/macOS).

Если в проекте уже используется другой venv (например, `.venv`), можно активировать его
и установить зависимости туда же. Не устанавливайте зависимости в системный Python через
глобальный `pip`.

Проверка, что используется именно venv:

```powershell
python -c "import sys; print(sys.executable)"
python -m pip list
```

В списке должны быть `python-docx`, `openpyxl` и `Pillow`. При нескольких версиях Python
используйте `py -3.12 -m venv .venv-ip-report` или полный путь к нужному `python.exe`.

## Быстрый запуск

После активации venv:

```powershell
python ip_report.py ip.txt -o report
```

Файл `ip.txt` может содержать строки в формате:

```text
      4 102.0.11.6
     18 102.220.160.110
```

Поддерживаются также строки `IP количество`, просто `IP` (считается одно подключение),
комментарии после `#`. Дубликаты IP суммируются. Поддерживается IPv4; IPv6 пока
пропускается с предупреждением.

Если в консоли Windows русский текст отображается некорректно, запустите
`chcp 65001` и задайте `$env:PYTHONIOENCODING='utf-8'` (удобнее всего делать это
в Windows Terminal). На содержимое DOCX/XLSX/CSV это не влияет: файлы пишутся в UTF-8.

## Режимы и параметры

```powershell
# Только DNS: PTR, FCrDNS, Team Cymru (ASN/страна/организация). Без HTTP.
python ip_report.py ip.txt -o report --no-http

# Геолокация только через DNS, но RDAP и проверка сайтов разрешены
python ip_report.py ip.txt -o report --geo dns

# С локальным журналом Fail2Ban и DNSBL
python ip_report.py ip.txt -o report --fail2ban-csv IDS-Fail2Ban.csv --dnsbl

# Свой порог «высокого объёма» и свой DNS
python ip_report.py ip.txt -o report --suspicious-volume 300 --dns 10.0.0.1

# Без попытки собрать PDF (PDF создаётся только при наличии LibreOffice)
python ip_report.py ip.txt -o report --no-pdf
```

Основные параметры:

| Параметр | Назначение |
|---|---|
| `-o, --output` | Каталог результатов. По умолчанию `ip_report_<дата_время>`. |
| `--no-http` | Отключить GeoJS, RDAP и проверку веб-заглушек. |
| `--geo {auto,dns,geojs}` | Источник геолокации. `auto` пробует GeoJS, при недоступности остаётся DNS. |
| `--no-rdap` | Не запрашивать RDAP (возраст доменов). |
| `--no-web` | Не проверять главные страницы доменов. |
| `--dnsbl` | Проверка по Spamhaus ZEN, SpamCop, Barracuda, UCEPROTECT L1. |
| `--fail2ban-csv` | CSV/журнал Fail2Ban с IP и событиями `Ban`. |
| `--suspicious-volume` | Порог подключений для подозрительных. `0` — авто: 1% объёма, но от 100 до 500. |
| `--new-domain-days` | Возраст домена, при котором он считается новым (по умолчанию 180). |
| `--dns` | DNS-сервер(ы) через запятую. Иначе автоопределение (`ipconfig`/`resolv.conf`). |
| `--threads` | Число потоков DNS/HTTP (по умолчанию 32). |
| `--timeout`, `--dns-timeout` | Таймауты HTTP и DNS. |
| `--force` | Разрешить запись в непустой каталог `-o`. |
| `--no-pdf` | Не пытаться конвертировать DOCX в PDF. |

## Отправка отчёта по электронной почте

Отправка включается при указании `--email-to`. Письмо отправляется после формирования
файлов; если письмо отправить не удалось, файлы остаются в каталоге, а скрипт завершается
с кодом 4.

Пример для Windows PowerShell (пароль передаётся через переменную окружения, а не в
командной строке):

```powershell
$env:IP_REPORT_SMTP_PASSWORD = "app-password"

python ip_report.py ip.txt -o report `
  --email-to recipient@example.com `
  --email-from report@example.com `
  --smtp-host smtp.example.com --smtp-port 587 --smtp-security starttls `
  --smtp-user report@example.com
```

Если пароль не задан ни в `--smtp-password`, ни в переменной окружения, а `--smtp-user`
указан, скрипт запросит пароль интерактивно (если консоль интерактивна). Для системных
задач/CI используйте переменную окружения `IP_REPORT_SMTP_PASSWORD`.

Несколько адресатов:

```powershell
--email-to first@example.com,second@example.com
# или несколько раз:
--email-to first@example.com --email-to second@example.com
```

Параметры SMTP:

| Параметр | Назначение |
|---|---|
| `--email-to` | Адресат(ы). Обязательно для отправки. |
| `--email-from` | Адрес отправителя. Если не задан и `--smtp-user` содержит `@`, будет использован он. |
| `--smtp-host` | SMTP-сервер. Обязательно для отправки. |
| `--smtp-port` | Порт SMTP. `0` — авто: 465 для `ssl`, 25 для `none`, иначе 587. |
| `--smtp-security` | `auto`, `starttls`, `ssl` или `none`. По умолчанию `auto`. |
| `--smtp-user` | Имя пользователя SMTP. Если не задано, аутентификация не выполняется (для relay-серверов). |
| `--smtp-password` | Пароль SMTP. Не рекомендуется: лучше через переменную окружения. |
| `--smtp-password-env` | Имя переменной окружения с паролем (по умолчанию `IP_REPORT_SMTP_PASSWORD`). |
| `--smtp-timeout` | Таймаут SMTP, сек (по умолчанию 30). |
| `--smtp-insecure` | Не проверять TLS-сертификат SMTP. Только для доверенных внутренних серверов с самоподписанным сертификатом. |
| `--email-subject` | Тема письма. По умолчанию формируется автоматически. |
| `--email-body` | Текст письма. По умолчанию формируется автоматически. |
| `--email-attach` | `all` (по умолчанию) — DOCX, XLSX, PDF (если есть), TXT-списки, CSV, JSON и диаграмма; `main` — только DOCX, XLSX и PDF (если есть). |

Пример для SSL (порт 465):

```powershell
$env:IP_REPORT_SMTP_PASSWORD = "app-password"

python ip_report.py ip.txt -o report `
  --email-to recipient@example.com --email-from report@example.com `
  --smtp-host smtp.example.com --smtp-port 465 --smtp-security ssl `
  --smtp-user report@example.com
```

Примечания:

- Параметры SMTP не записываются в `summary.json` и отчёт; пароль не выводится в лог.
- Режим `--smtp-security auto`: порт 465 — `ssl`; порт 25 — STARTTLS при поддержке сервера, иначе без шифрования; остальные порты — `starttls`.
- При `--smtp-security none` с `--smtp-user` скрипт предупреждает, что учётные данные передаются без шифрования.
- Для самоподписанного сертификата можно использовать `--smtp-insecure`, но это отключает проверку TLS.
- Вложения с кириллическими именами кодируются по RFC 2231; современные почтовые клиенты их корректно отображают.

## Что создаётся

В каталоге результатов:

- `Отчет_геолокация_IP.docx` — отчёт;
- `Геолокация_IP.xlsx` — полная таблица и листы «Сводка», «Все IP», «Легитимные»,
  «Подозрительные», «Требуют проверки», «Сканеры»;
- `legit_ips.txt` — легитимные IP, по одному в строке;
- `suspicious_ips.txt` — подозрительные IP;
- `not_legit_ips.txt` — IP вне легитимного списка: `IP<TAB>категория<TAB>подключений`;
- `all_ips.csv` — полная обогащённая таблица (UTF-8 с BOM, разделитель `;`);
- `summary.json` — сводка и метаданные;
- `category_chart.png` — диаграмма (если установлен Pillow);
- `Отчет_геолокация_IP.pdf` — только если найден LibreOffice.

## Как устроена классификация

1. **PTR + FCrDNS.** Если PTR подтверждается A-записью, адрес считается подтверждённым.
   Для общего PTR (несколько IP с одним именем) подтверждение одного адреса распространяется
   на остальные адреса группы.
2. **Team Cymru DNS** — ASN, страна регистрации, организация. Работает без HTTP.
3. **GeoJS** — город/регион/координаты, если HTTP доступен.
4. **RDAP** — дата регистрации домена. Новый домен с высоким объёмом подключений
   становится подозрительным; новый домен с небольшим объёмом — «требует проверки».
5. **Веб-заглушка.** Для доменов с высоким объёмом проверяется главная страница.
   Стандартная страница-заглушка усиливает подозрение, даже если RDAP для TLD не ответил.
6. **Fail2Ban / DNSBL** — опциональные признаки.
7. **Сканеры.** Известные PTR/ASN сканеров (Censys, Shadowserver, Stretchoid, SecuritySpace,
   Modat, Internet Census, Virginia Tech и др.) выделяются в отдельную безвредную категорию.

Категории:

- `legit` — легитимная почтовая инфраструктура;
- `suspicious` — высокий риск;
- `scanner` — безвредные интернет-сканеры;
- `other` — абонентские/облачные/непочтовые сети и неподтверждённый PTR;
- `unverified_noptr` — нет PTR;
- `unverified_newdomain` — новый домен с небольшим объёмом.

## Ограничения

- Геолокация по IP отражает регистрацию/маршрутизацию сети, а не физическое место сервера.
  Для Microsoft/Google/облаков страна и город могут быть anycast/CDN-выходом.
- PTR может установить владелец домена; FCrDNS снижает риск подделки, но не доказывает
  добросовестность отправителя. Особенно это касается сервисов массовых рассылок.
- Высокое число подключений не равно спаму: легитимный государственный или торговый шлюз
  может давать тысячи подключений.
- RDAP для отдельных TLD может быть недоступен или отвечать медленно. В этом случае
  возраст домена остаётся неизвестным, и решение принимается по PTR/FCrDNS, объёму,
  Fail2Ban/DNSBL и проверке веб-заглушки.
- Отчёт — вспомогательный инструмент приоритизации, а не окончательный вердикт.

## Приватность

При обычном режиме IP-адреса отправляются во внешние сервисы: Team Cymru (DNS), GeoJS
(HTTP), RDAP-реестры (HTTP), при `--dnsbl` — в DNSBL-списки, при проверке сайтов —
на главные страницы доменов. Для режима без HTTP используйте `--no-http`: останутся
только DNS-запросы (PTR/FCrDNS/Team Cymru).

При включённой отправке письма файлы отчёта передаются на указанный SMTP-сервер и
адресатам. Пароль SMTP не записывается в файлы отчёта и не выводится в лог; для
безопасности передавайте его через переменную окружения, а не через `--smtp-password`.

## Пример для текущего файла

```powershell
python ip_report.py ip.txt -o report_full --fail2ban-csv IDS-Fail2Ban.csv --dnsbl
```

На машине с работающим HTTP-доступом скрипт дополнительно определит город, возраст
доменов и веб-заглушки; без доступа к HTTP автоматически перейдёт на DNS-данные.
