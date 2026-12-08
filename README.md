# s3vault

s3vault — один Go-бинарник в трёх ролях:

- **архиватор**: `archive`, `upload`, `download` находят локальные файлы старше заданного периода, загружают их в S3-совместимое хранилище или локальную директорию, при необходимости шифруют на клиенте и скачивают уже в открытом виде;
- **S3-шлюз**: `server` поднимает SigV4-фасад перед S3/MinIO, отдаёт клиентам plaintext, может добавлять свой слой шифрования, держать дисковый кэш и разграничивать доступ статическими ключами или пользователями PostgreSQL;
- **локальный S3-сервер**: тот же `server` с `backend.type=local` — S3-совместимый API поверх каталога на диске, когда внешнее хранилище не нужно.

Роль задаётся командой, а не отдельным `mode` в конфиге: `archive`/`upload`/`download` — клиент, `server` — шлюз и S3-фасад; хранилищем для него служит внешний S3 или локальная директория.

Повторная загрузка того же содержимого пропускается по идентичности из заголовка объекта `S3VCTR01` (SHA-256 plaintext); ETag как хеш содержимого не используется. Legacy-объекты со старым `s3vault-*` user-metadata читаются как fallback, но новые Put его не пишут. После успешного upload локальный файл **не удаляется**, пока не указан `--delete-after-upload`. Если объект уже есть с тем же содержимым (skip) — `--delete-if-exists`.

Архитектура: [architecture.md](architecture.md). Известные расхождения с кодом: [problems.md](problems.md).

## Что уже есть и чего нет

Работает: `archive` (включая `--dry-run`), `upload`, `download`, `server` — S3 SigV4-фасад поверх S3 или локальной директории (с `backend.type=local` это локальный S3-сервер), `/health` + `/ready`, `cache stats|clear`, шифрование `none` / `native` / `command`, Prometheus-метрики (HTTP, S3 API, кэш, upload/download). Бэкенд хранения — S3 или локальная директория (`backend.type`).

Systemd-юнит есть в репозитории — `s3vault.service`, положить в `/etc/systemd/system/`. Ниже запуск бинарём. `Dockerfile` есть, см. «Образ» в разделе «Сборка».

## Сборка

Нужен Go 1.26+ (в `go.mod` зафиксирована версия языка, директивы `toolchain` нет — используйте установленный тулчейн).

```bash
git clone <repo>
cd s3vault
go build -ldflags "-X main.version=$(git describe --tags --always --dirty)" -o bin/s3vault ./cmd/s3vault
# или
make build
```

Проверки:

```bash
make test                                                    # go test -race -count=1 ./...
go vet ./...
gofmt -l .
golangci-lint run --new-from-rev=HEAD ./...                  # дерево не lint-clean: смотрите только свою дельту
go test -tags=integration -count=1 ./internal/integration/   # нужен доступ к S3, иначе skip; см. ниже
```

### Образ

```bash
docker build --build-arg VERSION=$(git describe --tags --always --dirty) -t s3vault .
```

Двухстадийная сборка: `golang:1.26-alpine` собирает статический бинарь (`CGO_ENABLED=0`), рантайм — `distroless/static-debian12:nonroot`, без shell и без libc.

Что стоит знать перед запуском:

- `server` по умолчанию слушает `127.0.0.1`, из контейнера это недостижимо, поэтому в образе задан `S3VAULT_SERVER_LISTEN=0.0.0.0:8080`. Сервер стартует либо с ключами S3-фасада (`S3VAULT_SERVER_S3_ACCESS_KEY`/`S3VAULT_SERVER_S3_SECRET_KEY`), либо с `S3VAULT_SERVER_AUTH_BACKEND=postgres` и DSN, так что один из источников identity придётся задать.
- Кэш выключен по умолчанию (`cache.enabled: false`) и не переживает перезапуск контейнера. Чтобы plaintext не терялся, смонтируйте том на `/cache` (`S3VAULT_CACHE_DIR=/cache`) — и держите в нём `0700`.
- `encryption.mode=command` из этого образа **не работает**: режим зовёт внешний `cryptcp`, которого в distroless нет. Берите `encryption.mode=native` либо свой образ с cryptcp.
- Секреты в образ не запекаются: `.env`, `*.pem`, `kek.bin` перечислены в `.dockerignore`, конфигурация приходит через env или смонтированный файл.

## Быстрый старт

Минимальные команды для трёх сценариев: шлюз без PostgreSQL, шлюз с PostgreSQL и архив. Подробный сквозной разбор с проверкой слоёв, чтения и метрик — в разделе «Сквозной сценарий: шлюз + архив» ниже.

Сначала соберите бинарь:

```bash
make build        # ./s3vault
```

### Хранилище

Для локального стенда поднимите MinIO и PostgreSQL из репозитория. Для архива и static-шлюза PostgreSQL не нужен, но лишний контейнер не мешает:

```bash
docker compose -f compose.e2e.yaml up -d
```

MinIO будет на `127.0.0.1:9000`, бакет `s3vault`, креды `s3vault` / `s3vaulttest`. Дальше считаем, что хранилище — S3/MinIO. Если оно у вас уже есть, подставьте свои значения.

```bash
# доступ шлюза (или архива) к хранилищу
export S3VAULT_S3_ENDPOINT=http://127.0.0.1:9000
export S3VAULT_S3_REGION=us-east-1
export S3VAULT_S3_BUCKET=s3vault
export S3VAULT_S3_ACCESS_KEY=s3vault
export S3VAULT_S3_SECRET_KEY=s3vaulttest
export S3VAULT_S3_PATH_STYLE=true
```

`S3VAULT_S3_*` — это доступ **шлюза или клиента к хранилищу**; ключи, по которым клиенты входят в шлюз, задаются отдельно (`S3VAULT_SERVER_S3_*` или пользователями PostgreSQL).

### Шлюз без PostgreSQL

Одна статическая пара ключей на всех клиентов. Подходит для одного доверенного контура или для проверки стенда.

```bash
# слой шифрования шлюза; для минимума — none, см. «Шифрование»
export S3VAULT_ENCRYPTION_MODE=none

# frontend: по этой паре клиенты подписывают запросы к шлюзу
export S3VAULT_SERVER_S3_ACCESS_KEY=vaultak
export S3VAULT_SERVER_S3_SECRET_KEY=vaultsk
export S3VAULT_SERVER_S3_BUCKET=s3vault   # виртуальный бакет фасада

s3vault server --listen 127.0.0.1:8080 --s3-listen 127.0.0.1:8333
```

Проверка:

```bash
curl -fsS http://127.0.0.1:8080/health   # ok
curl -fsS http://127.0.0.1:8080/ready    # ok

AWS_ACCESS_KEY_ID=vaultak AWS_SECRET_ACCESS_KEY=vaultsk \
  aws --endpoint-url http://127.0.0.1:8333 \
  s3api list-objects-v2 --bucket s3vault --region us-east-1
```

Клиент обязан использовать то же имя виртуального бакета (`S3VAULT_SERVER_S3_BUCKET`), иначе первая же операция вернёт `403`. `--s3-listen` можно опустить — тогда S3-фасад мультиплексируется на `--listen`; `/health` и `/ready` остаются обычными HTTP-путями.

Если вместо S3 нужен локальный каталог:

```bash
export S3VAULT_BACKEND_TYPE=local
export S3VAULT_BACKEND_LOCAL_DIR=/srv/s3vault/objects
export S3VAULT_S3_ENDPOINT= S3VAULT_S3_BUCKET=
# ключи фасада те же; виртуальный бакет — S3VAULT_SERVER_S3_BUCKET или s3vault
```

### Шлюз с PostgreSQL

То же хранилище, но identity берётся из БД: у каждого пользователя свой `access_key_id`/`secret_key`, прозрачный префикс и, опционально, общий профиль шифрования и своя S3-цель. Статические `S3VAULT_SERVER_S3_*` в этом режиме должны быть пустыми. Если static-шлюз из предыдущего варианта уже запущен, остановите его: порты те же.

```bash
# PostgreSQL из compose.e2e.yaml: 127.0.0.1:15432, s3vault/s3vaulttest, БД s3vault
export S3VAULT_SERVER_AUTH_BACKEND=postgres
export S3VAULT_SERVER_AUTH_DSN='postgres://s3vault:s3vaulttest@127.0.0.1:15432/s3vault?sslmode=disable'

# мастер-ключ AES-256-GCM для секретов в БД: ровно 32 байта в base64.
# Сгенерируйте один раз и сохраните: пересоздание сделает старые секреты нечитаемыми.
umask 077
mkdir -p "$HOME/.config/s3vault"
head -c 32 /dev/urandom | base64 > "$HOME/.config/s3vault/master.key"
export S3VAULT_SERVER_AUTH_MASTER_KEY="$(cat "$HOME/.config/s3vault/master.key")"
# в бою: /etc/s3vault/master.key, владелец — пользователь s3vault, режим 0600

unset S3VAULT_SERVER_S3_ACCESS_KEY S3VAULT_SERVER_S3_SECRET_KEY
```

Схема создастся автоматически при первой команде. Создайте пользователя; секрет показывается один раз:

```bash
s3vault user add --name alice --prefix tenant-a
# access_key_id=S3V...
# secret_key=...
```

Шифрование слоя шлюза задаётся тем же `S3VAULT_ENCRYPTION_MODE`; профиль, назначенный пользователю, переопределяет его для этого пользователя.

Запуск шлюза:

```bash
s3vault server --listen 127.0.0.1:8080 --s3-listen 127.0.0.1:8333
```

Клиент на **другом хосте или в отдельном окружении** использует выданные ключи, а не креды MinIO:

```bash
export S3VAULT_S3_ENDPOINT=http://127.0.0.1:8333
export S3VAULT_S3_BUCKET=s3vault
export S3VAULT_S3_ACCESS_KEY=S3V...       # access_key_id из user add
export S3VAULT_S3_SECRET_KEY=...          # secret_key из user add
export S3VAULT_S3_PATH_STYLE=true
```

Опционально: общий профиль шифрования и общая цель S3 (форматы файлов — в разделах ниже).

```bash
s3vault profile add --name shared-native --file native.json
s3vault target add --name archive-a --profile target.json
s3vault user add --name bob --prefix tenant-b \
  --encryption-profile shared-native --s3-target archive-a
```

Подробности: «Пользователи gateway в PostgreSQL» и «Конечный S3 пользователя» ниже.

### Архив

`archive` находит файлы старше `--older-than` и загружает их. Локальные файлы по умолчанию остаются на диске; удалить их после успешной загрузки можно через `--delete-after-upload`.

Сначала создайте тестовые файлы:

```bash
D=/tmp/demo; mkdir -p "$D/logs"
head -c 4096 /dev/urandom > "$D/logs/app.log"
printf 'hello from s3vault\n' > "$D/logs/notes.txt"
touch -d '10 days ago' "$D/logs/"*        # иначе archive не увидит файлы при --older-than 7d
```

#### Напрямую в хранилище

Шлюза нет; клиент сам ходит в S3 и снимает свой слой при `download`. Если окружение хранилища уже экспортировано выше, блок `export` можно пропустить.

```bash
export S3VAULT_S3_ENDPOINT=http://127.0.0.1:9000
export S3VAULT_S3_REGION=us-east-1
export S3VAULT_S3_BUCKET=s3vault
export S3VAULT_S3_ACCESS_KEY=s3vault
export S3VAULT_S3_SECRET_KEY=s3vaulttest
export S3VAULT_S3_PATH_STYLE=true
export S3VAULT_ENCRYPTION_MODE=none        # или native/command, см. «Шифрование»

s3vault archive "$D/logs" --older-than 7d --prefix demo --dry-run
s3vault archive "$D/logs" --older-than 7d --prefix demo
s3vault download demo/notes.txt "$D/back.txt"
cmp "$D/logs/notes.txt" "$D/back.txt" && echo ok
```

#### Через шлюз

Клиент указывает `s3.endpoint` на фасад и использует frontend-ключи шлюза (static) либо `access_key_id`/`secret_key` пользователя PostgreSQL:

```bash
export S3VAULT_S3_ENDPOINT=http://127.0.0.1:8333
export S3VAULT_S3_BUCKET=s3vault
export S3VAULT_S3_ACCESS_KEY=vaultak        # или access_key_id пользователя БД
export S3VAULT_S3_SECRET_KEY=vaultsk        # или secret_key пользователя БД
export S3VAULT_S3_PATH_STYLE=true
export S3VAULT_ENCRYPTION_MODE=none         # слой шлюза добавляется отдельно

s3vault archive "$D/logs" --older-than 7d --prefix demo
s3vault download demo/notes.txt "$D/back-via-gw.txt"
```

Шлюз обязан быть и на пути чтения: `download` снимает слой клиента, шлюз — свой. Если читать объект напрямую из хранилища, останется слой шлюза; если читать через фасад сторонним S3-клиентом, останется клиентский слой. Подробнее — «Режимы работы» и «Сквозной сценарий» ниже.

## Сквозной сценарий: шлюз + архив

Сквозной сценарий целиком: файлы → клиент → шлюз → хранилище и обратно. Команды копируются как есть; порты по умолчанию — `8080` (`/health`, `/ready`), `8333` (S3-фасад), `9090` (метрики). Термины ниже — **хранилище**, **клиент**, **шлюз**, см. «Режимы работы».

```bash
make build                                        # ./s3vault

D=/tmp/demo; mkdir -p "$D/logs"                   # данные для архива
head -c 4096 /dev/urandom > "$D/logs/app.log"
printf 'hello from s3vault\n' > "$D/logs/notes.txt"
touch -d '10 days ago' "$D/logs/"*                # mtime старше 7 дней, иначе archive их не увидит

umask 077 && dd if=/dev/urandom of="$D/kek.bin" bs=32 count=1   # боевой путь — /etc/s3vault/kek.bin, 0600
```

### 1. Хранилище

```bash
docker compose -f compose.e2e.yaml up -d   # из корня репозитория: MinIO на :9000, бакет s3vault, креды s3vault/s3vaulttest
```

### 2. Шлюз

`S3VAULT_S3_*` — доступ шлюза к хранилищу, `S3VAULT_SERVER_S3_*` — ключи фасада, по которым с ним говорят клиенты. Шифрование — `native` с KEK, слой шлюза.

```bash
export S3VAULT_S3_ENDPOINT=http://127.0.0.1:9000
export S3VAULT_S3_REGION=us-east-1
export S3VAULT_S3_BUCKET=s3vault
export S3VAULT_S3_ACCESS_KEY=s3vault
export S3VAULT_S3_SECRET_KEY=s3vaulttest
export S3VAULT_S3_PATH_STYLE=true

export S3VAULT_ENCRYPTION_MODE=native
export S3VAULT_ENCRYPTION_NATIVE_WRAP=keyfile
export S3VAULT_ENCRYPTION_NATIVE_KEY_FILE="$D/kek.bin"

export S3VAULT_SERVER_S3_ACCESS_KEY=vaultak
export S3VAULT_SERVER_S3_SECRET_KEY=vaultsk
export S3VAULT_SERVER_S3_BUCKET=s3vault   # виртуальный бакет фасада

s3vault server --s3-listen 127.0.0.1:8333
```

Клиентский `S3VAULT_S3_BUCKET` обязан совпасть с виртуальным бакетом фасада, иначе `403 Forbidden` на первой же операции. Бакет шлюза по умолчанию равен его же `s3.bucket` (здесь `s3vault`), а при `S3VAULT_SERVER_S3_BUCKET_AS_PREFIX=true` подходит любое имя — оно становится префиксом ключа.

Ключи в этой схеме три, и их легко спутать, потому что все три живут в одном пространстве имён — `S3VAULT_S3_*`:

| пара | где задаётся | чья это пара |
| --- | --- | --- |
| креды хранилища | `S3VAULT_S3_ACCESS_KEY` / `S3VAULT_S3_SECRET_KEY` у шлюза | MinIO: `s3vault` / `s3vaulttest` |
| фронтенд шлюза | `S3VAULT_SERVER_S3_ACCESS_KEY` / `S3VAULT_SERVER_S3_SECRET_KEY` | свои; ими шлюз проверяет входящий SigV4 |
| креды клиента | `S3VAULT_S3_ACCESS_KEY` / `S3VAULT_S3_SECRET_KEY` у клиента | копия фронтенд-пары шлюза: `vaultak` / `vaultsk` |

В `server.auth.backend=postgres` фронтенд-пары нет: её место занимают пользователи БД, а `S3VAULT_SERVER_S3_*` должны оставаться пустыми.

Правило: `S3VAULT_S3_*` — это всегда «кем я являюсь для своего хранилища», а `S3VAULT_SERVER_S3_*` — «кем я пускаю к себе». Проверить, что пары разные, нечем, и задать их одинаковыми можно — тогда шлюз держит и ключи от себя, и ключи, которыми ходит в хранилище. В шагах 4 и 5 клиент намеренно меняет `S3VAULT_S3_*` на креды MinIO: то же место конфигурации, другой адресат.

### 3. Клиент архивирует через шлюз

Отдельный терминал. `s3.endpoint` теперь смотрит на шлюз, и S3-кредами клиента становятся фронтенд-ключи шлюза из шага 2 — не креды MinIO, а другая пара.

```bash
export S3VAULT_S3_ENDPOINT=http://127.0.0.1:8333
export S3VAULT_S3_BUCKET=s3vault
export S3VAULT_S3_ACCESS_KEY=vaultak
export S3VAULT_S3_SECRET_KEY=vaultsk
export S3VAULT_S3_PATH_STYLE=true
export S3VAULT_ENCRYPTION_MODE=native
export S3VAULT_ENCRYPTION_NATIVE_WRAP=keyfile
export S3VAULT_ENCRYPTION_NATIVE_KEY_FILE="$D/kek.bin"

s3vault archive "$D/logs" --older-than 7d --prefix demo --dry-run
s3vault archive "$D/logs" --older-than 7d --prefix demo
```

```text
level=INFO msg=file op=archive path=notes.txt key=demo/notes.txt size=19 dry_run=false
level=INFO msg=file op=archive path=app.log key=demo/app.log size=4096 dry_run=false
found=2 uploaded=2 skipped=0 failed=0 bytes_uploaded=4115 duration=14ms
```

Ключ объекта — `--prefix` клиента плюс путь относительно `/tmp/demo/logs`; `s3.prefix` шлюза пуст, поэтому общего корня сверху нет. Шифрование можно целиком отдать шлюзу (клиент с `encryption.mode=none` без CryptoPro) — см. топологию B.

### 4. Что видит хранилище

Один и тот же `notes.txt` (19 байт) — напрямую в хранилище и через шлюз:

```bash
# тот же файл мимо шлюза: 1 слой
S3VAULT_S3_ENDPOINT=http://127.0.0.1:9000 S3VAULT_S3_BUCKET=s3vault \
S3VAULT_S3_ACCESS_KEY=s3vault S3VAULT_S3_SECRET_KEY=s3vaulttest S3VAULT_S3_PATH_STYLE=true \
S3VAULT_ENCRYPTION_MODE=native S3VAULT_ENCRYPTION_NATIVE_WRAP=keyfile S3VAULT_ENCRYPTION_NATIVE_KEY_FILE="$D/kek.bin" \
  s3vault upload "$D/logs/notes.txt" --prefix demo-direct

AWS_ACCESS_KEY_ID=s3vault AWS_SECRET_ACCESS_KEY=s3vaulttest \
  aws --endpoint-url http://127.0.0.1:9000 s3 ls s3://s3vault/ --recursive
```

```text
2026-09-29 20:29:20        390 demo-direct/notes.txt
2026-09-29 20:29:20        761 demo/notes.txt
```

Лишние 371 байт — слой шлюза: ещё один контейнер `S3VCTR01` плюс конверт `S3VLT01`. **Вложенный слой в сырых байтах не виден**: шифротекст внешнего слоя лежит поверх всего объекта клиента, а не рядом с ним, поэтому подряд двух `S3VCTR01` в объекте не будет. Вложенность проверяется чтением.

### 5. Чтение: шлюз обязан быть и на пути чтения

```bash
s3vault download demo/notes.txt "$D/back.txt"      # тем же клиентским окружением
cmp "$D/logs/notes.txt" "$D/back.txt" && echo ok
```

`ok` — два процесса сняли по одному слою. Две типовые ошибки дают не мусор, а ровно «снят один слой»:

```bash
# мимо шлюза, прямо из хранилища: снят слой шлюза, шифротекст клиента остался
S3VAULT_S3_ENDPOINT=http://127.0.0.1:9000 S3VAULT_S3_BUCKET=s3vault \
S3VAULT_S3_ACCESS_KEY=s3vault S3VAULT_S3_SECRET_KEY=s3vaulttest \
  s3vault download demo/notes.txt "$D/direct.bin"   # 390 байт вместо 19
head -c 8 "$D/direct.bin"                           # S3VCTR01

# через фасад, но сторонним клиентом: снят слой шлюза, слой клиента — наружу
AWS_ACCESS_KEY_ID=vaultak AWS_SECRET_ACCESS_KEY=vaultsk \
  aws --endpoint-url http://127.0.0.1:8333 s3 cp s3://s3vault/demo/notes.txt "$D/aws.bin" \
  --region us-east-1                                 # тоже 390 байт, не plaintext
```

Оба файла — корректные объекты в один слой, просто не то, чего ждали. Для отдачи plaintext клиент должен идти в фасад тем же путём, каким шёл записью.

### 6. Повторный прогон, health, метрики

```bash
s3vault archive "$D/logs" --older-than 7d --prefix demo
# found=2 uploaded=0 skipped=2 failed=0 bytes_uploaded=0 duration=7ms

curl -fsS http://127.0.0.1:8080/health; echo   # ok
curl -fsS http://127.0.0.1:8080/ready; echo    # ok — дешёвый HEAD в хранилище
curl -s http://127.0.0.1:9090/metrics | grep s3vault_s3_requests_total
# s3vault_s3_requests_total{op="put",result="ok"} 2
```

Skip срабатывает по SHA-256 plaintext, а не по ETag, поэтому смена ключей сама по себе не перезаливает объект. Локальные файлы остаются на месте — убрать их можно только `--delete-after-upload`.

### 7. То же без Docker: хранилище в локальной директории

```bash
# шлюз: шифрование и ключи фасада из шага 2, вместо доступа в MinIO — директория
S3VAULT_BACKEND_TYPE=local S3VAULT_BACKEND_LOCAL_DIR="$D/objects" S3VAULT_S3_ENDPOINT= S3VAULT_S3_BUCKET= \
  s3vault server --s3-listen 127.0.0.1:8333

# клиент — как в шаге 3, меняется только S3VAULT_S3_ENDPOINT
find "$D/objects" -type f
```

Настоящий бакет не нужен: виртуальный бакет фасада тогда дефолтный (`s3vault`), слои и ключи ведут себя так же.

### 8. Уборка

```bash
docker compose -f compose.e2e.yaml down -v
rm -rf "$D"
```

## Режимы работы

В проекте три сущности. Путать их не надо — из этого путания растут почти все вопросы конфигурации.

| Сущность | Что это | Как задаётся |
| --- | --- | --- |
| **Хранилище** | Где физически лежат объекты: чужой S3/MinIO **или** локальная директория | `backend.type: s3 \| local` |
| **Клиент** | s3vault, который читает или пишет в хранилище. Своего хранилища у него нет | `archive`, `upload`, `download` |
| **Шлюз** | s3vault, у которого **тоже нет своего хранилища**: он стоит перед хранилищем, отдаёт plaintext и **сам является клиентом этого хранилища** | `s3vault server` |

Слово «server» в имени команды означает **шлюз**, а не хранилище. Сторонний S3-сервер в этих доках называется **хранилищем**. Ключа `role:` или `mode:` в конфиге нет и не нужно: роль задаётся командой, второго источника истины быть не должно.

Шлюз отдаёт наружу **один** фронтенд — **S3-фасад** (SigV4, для `aws-cli` и SDK). Обычный HTTP-слушатель несёт только `/health` и `/ready`. Bearer-фронтенд `HTTP /files` и режим `remote.url` удалены: и шлюз, и его клиенты говорят на одном протоколе — S3.

Ровно так же расходятся и ключи: `S3VAULT_SERVER_S3_*` — фронтенд самого шлюза, те, кто входит в него; `S3VAULT_S3_*` — пара, которой шлюз сам представляется своему хранилищу (фронтенд-ключи следующего шлюза, если хранилище — шлюз, иначе креды S3). Это разные пары, задать их одинаковыми не мешает ничего, но тогда шлюз держит и ключи от себя, и ключи в хранилище. Наглядная разбивка — в «Сквозном сценарии», назначение полей по ролям — в [architecture.md](architecture.md#which-config-keys-each-role-reads).

```text
исходные файлы на диске
   │
   ▼
клиент: archive | upload                     клиент: download
   │                                              │
   └──────── S3-протокол ────────────► шлюз ────► хранилище
      (или напрямую в хранилище       (server; сам клиент хранилища)
       когда s3.endpoint — реальный S3)
```

Отсюда два правила, которые иначе приходится выводить самим:

- **Слоёв в объекте столько, сколько s3vault-процессов обернули байты.** Клиент пишет прямо в хранилище — 1 слой. На пути есть шлюз — 2 (внешний шлюзовой, внутренний клиентский). `aws s3 cp` в шлюз даёт 1 слой: клиент, который не s3vault, ничего не добавляет.
- **Чтение снимает ровно один слой.** Поэтому объект читается как plaintext одним процессом только если в нём ровно один слой. Если шлюз есть на пути записи, он обязан быть и на пути чтения: два слоя снимают два разных процесса, по порядку.

### Топология A — клиент напрямую в S3

Самая обычная. Шлюза нет, слоёв один, клиент ходит в S3 напрямую.

```bash
export S3VAULT_S3_ENDPOINT=http://s3.local.example
export S3VAULT_S3_BUCKET=test
export S3VAULT_S3_ACCESS_KEY=... S3VAULT_S3_SECRET_KEY=...
s3vault archive /data/app --older-than 7d
s3vault download backups/logs/app.log /tmp/app.log
```

### Топология B — клиенты без CryptoPro через шлюз

Шлюз с `encryption.mode: command` держит СКЗИ. Клиент без CryptoPro указывает `s3.endpoint` **на S3-фасад шлюза** и использует его frontend-ключи как свои S3-креды. Отдельного канала записи нет: `archive`/`upload` кладут объект по `PutObject`, шлюз добавляет свой слой.

```bash
# на хосте-шлюзе
# ── Хранилище: доступ шлюза к S3 (backend.type=s3 по умолчанию) ──
export S3VAULT_S3_ENDPOINT=http://s3.local.example:9000
export S3VAULT_S3_REGION=us-east-1
export S3VAULT_S3_BUCKET=s3vault           # реальный бакет в хранилище
export S3VAULT_S3_ACCESS_KEY=...
export S3VAULT_S3_SECRET_KEY=...
export S3VAULT_S3_PATH_STYLE=true          # обычно для MinIO
# S3VAULT_S3_PREFIX=backups                # необязательно: общий корень ключей

# ── СКЗИ: command + КриптоПро (cryptcp через обёртки) ──
export S3VAULT_ENCRYPTION_MODE=command
export S3VAULT_ENCRYPTION_COMMAND_PROVIDER=cryptopro      # дефолт cryptopro
export S3VAULT_ENCRYPTION_COMMAND_THUMBPRINT=afa43c43975fbfc700f051fd62016e1571e7e025
export S3VAULT_ENCRYPTION_COMMAND_ENCRYPT=/usr/local/libexec/s3vault/cryptcp-encrypt
export S3VAULT_ENCRYPTION_COMMAND_DECRYPT=/usr/local/libexec/s3vault/cryptcp-decrypt
export S3VAULT_ENCRYPTION_COMMAND_TIMEOUT=30m             # дефолт 30m
export CRYPTOPRO_PIN=...            # только download/server, если контейнер защищён паролем
# CRYPTCP=/opt/cprocsp/bin/ia32/cryptcp                    # 32-bit; дефолт amd64

# ── S3-фасад: ключи, по которым в шлюз ходят клиенты ──
export S3VAULT_SERVER_S3_ACCESS_KEY=vaultak
export S3VAULT_SERVER_S3_SECRET_KEY=vaultsk
export S3VAULT_SERVER_S3_BUCKET=my-bucket  # виртуальный бакет фасада
s3vault server --s3-listen 127.0.0.1:8333

# на хосте-клиенте — s3.* смотрит на шлюз, своих ключей CryptoPro/S3 нет
export S3VAULT_S3_ENDPOINT=http://gw.example:8333
export S3VAULT_S3_ACCESS_KEY=vaultak
export S3VAULT_S3_SECRET_KEY=vaultsk
export S3VAULT_S3_BUCKET=my-bucket
export S3VAULT_S3_PATH_STYLE=true
s3vault archive /var/log/app --older-than 7d
s3vault download logs/app/app.log /tmp/app.log   # читается тем же путём
```

Обязательны `S3VAULT_ENCRYPTION_MODE=command` и обе argv-обёртки `..._ENCRYPT`/`..._DECRYPT` — без них старт падает (`encryption.command encrypt and decrypt argv must be set`). `PROVIDER=cryptopro` и `TIMEOUT=30m` — дефолтные. `THUMBPRINT` здесь обязателен: в argv только путь обёртки, авто-вывод из argv пуст, а обёртка без `CRYPTOPRO_THUMBPRINT`/аргумента завершается ошибкой; списки argv из env — через запятую. `CRYPTOPRO_PIN` — только env и только для защищённого контейнера на `download`/`server`. Сертификат, контейнер и обёртки — раздел «КриптоПро CSP (`cryptcp`)» ниже; YAML-эквивалент — `s3vault.example.yaml:37–43`.

`S3VAULT_S3_*` на шлюзе — это доступ **шлюза к хранилищу** (backend), а `S3VAULT_SERVER_S3_*` — frontend-ключи и виртуальный бакет **S3-фасада**, по которым в шлюз ходят клиенты. Это две независимые пары: backend-креды на клиент не попадают, а бакет хранилища (`S3VAULT_S3_BUCKET=s3vault`) не обязан совпадать с виртуальным бакетом фасада (`S3VAULT_SERVER_S3_BUCKET=my-bucket`). Полная форма — секции `s3:` и `server:` в [s3vault.example.yaml](s3vault.example.yaml); при `backend.type: local` вместо `S3VAULT_S3_*` см. топологию C.

`S3VAULT_SERVER_S3_BUCKET` в примере не декоративный: клиентский `S3VAULT_S3_BUCKET` должен совпасть с виртуальным бакетом фасада, иначе первая же операция вернёт `403 Forbidden`. Без этой строки бакет шлюза берётся из его `s3.bucket`; `S3VAULT_SERVER_S3_BUCKET_AS_PREFIX=true` допускает любое имя на стороне клиента, превращая его в префикс ключа.

**Клиент читает и пишет симметрично.** Оба направления идут через один и тот же `s3.endpoint`, поэтому объект в двух слоях (внешний шлюзовой, внутренний клиентский) снимается двумя процессами по порядку: шлюз снимает свой слой на `GetObject`, клиент — свой на `download`. Былого «только запись» больше нет. Удалены вместе с режимом: `remote.url`, `S3VAULT_SERVER_TOKEN` и лимитер `remote.rate_limit_bps`.

Рабочий пример этого контура — [example/command/gateway.sh](example/command/gateway.sh) (шлюз с `encryption.mode=command`, где внешняя команда — `openssl`, ключ из thumbprint) и [example/command/archive.sh](example/command/archive.sh) (архив каталога через фасад).

### Топология C — шлюз поверх локального каталога

`backend.type: local` — хранилище на той же машине. Шлюз при этом всё равно клиент хранилища, и S3-фасад работает без настоящего бакета (имя виртуального бакета — `server.s3_bucket`, иначе `s3.bucket`, иначе `s3vault`).

```bash
export S3VAULT_BACKEND_TYPE=local
export S3VAULT_BACKEND_LOCAL_DIR=/srv/s3vault/objects
export S3VAULT_SERVER_S3_ACCESS_KEY=vaultak
export S3VAULT_SERVER_S3_SECRET_KEY=vaultsk
s3vault server --s3-listen 127.0.0.1:8333
```

Подробности ролей и таблица «какие ключи читает какая роль» — [architecture.md](architecture.md#roles-and-topology).

## Развёртывание

1. Соберите бинарь на машине, где лежат логи/данные, либо скопируйте `bin/s3vault`.
2. Создайте бакет в AWS S3 или MinIO / другом S3-compatible API.
3. Задайте конфигурацию (файл и/или переменные окружения). **Секреты не кладите в YAML** — используйте env или файлы ключей с правами `0600`.
4. Проверьте список файлов без загрузки: `s3vault archive /data/app --dry-run`.
5. Запустите реальный `archive`, затем при необходимости `download` или `server`.
6. По желанию повесьте `archive` на cron/systemd timer.

Бинарный файл не требует runtime, кроме доступа к диску, сети до S3 и (для `command`) внешней программы шифрования в `PATH`.

### Конфигурация

Приоритет: **флаги CLI > переменные окружения > YAML > значения по умолчанию**.

Файл (необязателен): `--config path.yaml`, иначе `./s3vault.yaml` или `$XDG_CONFIG_HOME/s3vault/s3vault.yaml`.

Пример: [s3vault.example.yaml](s3vault.example.yaml).

Переменные — префикс `S3VAULT_`, точки в ключе заменяются на `_`:

| Переменная | Назначение |
| --- | --- |
| `S3VAULT_BACKEND_TYPE` | Бэкенд хранения: `s3` (по умолчанию) или `local` |
| `S3VAULT_BACKEND_LOCAL_DIR` | Директория объектов при `backend.type=local` |
| `S3VAULT_S3_ENDPOINT` | URL API. Пусто = AWS. Для MinIO: `http://s3.example:9000` |
| `S3VAULT_S3_REGION` | Регион (для MinIO часто `us-east-1`) |
| `S3VAULT_S3_BUCKET` | Бакет |
| `S3VAULT_S3_PREFIX` | Префикс ключей объектов |
| `S3VAULT_S3_ACCESS_KEY` | Access key |
| `S3VAULT_S3_SECRET_KEY` | Secret key |
| `S3VAULT_S3_SESSION_TOKEN` | Session token, если нужен |
| `S3VAULT_S3_PATH_STYLE` | `true` для большинства MinIO |
| `S3VAULT_ENCRYPTION_MODE` | `none`, `native`, `command` |
| `S3VAULT_LOG_LEVEL` | `debug`, `info`, `warn`, `error` |
| `S3VAULT_CACHE_ENABLED` | `true` — persistent plaintext disk cache for HTTP/S3 (default `false`) |
| `S3VAULT_SERVER_AUTH_BACKEND` | `static` (по умолчанию) или `postgres` |
| `S3VAULT_SERVER_AUTH_DSN` | PostgreSQL DSN для `backend=postgres` |
| `S3VAULT_SERVER_AUTH_MAX_CONNS` | Размер пула pgx (default `8`) |
| `S3VAULT_SERVER_AUTH_QUERY_TIMEOUT` | Таймаут одного auth-запроса (default `2s`) |
| `S3VAULT_SERVER_AUTH_TARGET_POOL_MAX` | Максимум `ObjectStore` для целей пользователей (default `64`) |
| `S3VAULT_SERVER_AUTH_TARGET_POOL_IDLE` | Простой цели до вытеснения из пула (default `15m`) |
| `S3VAULT_SERVER_AUTH_MASTER_KEY` | Base64 ровно 32 байта; ключ AES-256-GCM для secret в БД. Env-only |
| `S3VAULT_SERVER_S3_ACCESS_KEY` | Frontend SigV4 access key (обязателен вместе с secret в `static`) |
| `S3VAULT_SERVER_S3_SECRET_KEY` | Frontend SigV4 secret |
| `S3VAULT_SERVER_S3_LISTEN` | Отдельный bind для S3; пусто = multiplex на `server.listen` |
| `S3VAULT_SERVER_S3_BUCKET` | Virtual bucket name (default = `s3.bucket`) |
| `S3VAULT_SERVER_S3_BUCKET_AS_PREFIX` | `true` — имя bucket в URL → префикс ключа в backend (default `false`) |
| `S3VAULT_SERVER_S3_REGION` | Region для SigV4 (default `us-east-1`) |

Файл `.env` использует те же имена `S3VAULT_*`. CLI его сам не читает — сделайте `set -a && source .env && set +a` или экспортируйте переменные иначе. Integration-тесты подхватывают `.env` автоматически.

### Бэкенд хранения: S3 или локальная директория

`backend.type` выбирает, куда пишет `archive` / `upload` и откуда читают `download` и `server`:

```yaml
backend:
  type: local
  local:
    dir: /srv/s3vault/objects
```

Форму объекта задаёт **только** `encryption.mode`, на любом бэкенде: `none` — голый
payload без контейнера, `native`/`command` — `S3VCTR01` + payload. Отдельного ключа
`backend.local.layout` больше нет, и оставшийся ключ отвергается на старте.

То же самое только через окружение — YAML при этом не нужен вовсе:

```bash
export S3VAULT_BACKEND_TYPE=local
export S3VAULT_BACKEND_LOCAL_DIR=/srv/s3vault/objects
export S3VAULT_S3_PREFIX=backups          # необязательно: общий префикс ключей

s3vault archive /data/app --older-than 7d
s3vault download backups/app.log /tmp/app.log
```

Как и для остальных настроек, приоритет прежний: флаги > `S3VAULT_*` > YAML > умолчания, так что `S3VAULT_BACKEND_TYPE=local` переопределяет `backend.type: s3` из файла.

При `type: local` секция `s3:` не нужна (кроме `s3.prefix`, если хотите общий префикс ключей), а ключи объектов становятся путями внутри `dir`: `backups/logs/app.log` → `/srv/s3vault/objects/backups/logs/app.log`. Бэкенд хранит байты ровно как их отдали, поэтому при одном и том же `encryption.mode` формат объекта совпадает с S3, и шифрование, dedup по SHA-256, `download` и S3 SigV4-фасад работают одинаково на обоих. Директория создаётся с правами `0700`, файлы объектов — `0600`, запись атомарна (temp-файл в `.s3vault-tmp/` + `rename`). Внутри `dir` живёт служебная `.s3vault-index/` — кэш sha256 и версии файла (`size`, `mtime`, `ctime`, inode) для `HEAD` (по умолчанию 8 шардов, `S3VAULT_BACKEND_LOCAL_INDEX_SHARDS`); она не является объектом, при отсутствии прогревается автоматически двумя горутинами, а обслуживается по одному шарду раз в 12 часов. `ctime` нельзя откатить из userspace, поэтому синхронизация, которая перезаписала файл с сохранением размера и `mtime` (`rsync -t`, `cp -p`, распаковка архива), всё равно сбрасывает запись и хеш пересчитывается.

`encryption.mode: none` пишет **голый payload без заголовка `S3VCTR01`** — в каталоге (и в бакете) получаются обычные файлы. Это удобно, если содержимое должны читать/писать другие инструменты или человек, и верно на любом бэкенде, включая S3.

Что из этого следует: без заголовка хранить `enc` некуда, но и не нужно — режим `none` по определению ничего не шифрует, поэтому payload всегда plaintext. Идентичность объекта едет в S3 user-metadata (`s3vault-sha256`, `s3vault-size`), а на локальном бэкенде выводится хешированием файла, поэтому dedup по SHA, `--delete-if-exists` и `x-amz-checksum-sha256` продолжают работать. Внутренний `ETag` локального store остаётся синтетическим (размер + mtime) и используется только как fallback; в ответах S3-фасада и `GET`, и `HEAD` отдают `ETag` = plaintext SHA-256.

Единственное место, где объект без контейнера читается «на глаз», — `decryptLegacy`: без заголовка нет `enc`, и остаётся magic/type-детекция. Она проверяет обе магии шифротекста (`S3VLT01` и конверт OpenSSL `Salted__`) и при совпадении **отказывается**, а не копирует мусор. Ложное срабатывание возможно только на 8-байтовом префиксе: plaintext-файл, начинающийся с `Salted__`, будет отвергнут с внятной ошибкой.

Особенности локального бэкенда: `ListObjectsV2` обходит всё дерево (стоимость линейна по числу объектов); ключ не может одновременно быть файлом и каталогом (в S3 допустимы и `a`, и `a/b`); внутренний ETag store синтетический (размер + mtime), но в ответах фасада `GET` и `HEAD` отдают plaintext SHA-256, а `List` берёт SHA-256 из индекса, если версия файла там есть, и иначе оставляет синтетический валидатор — листинг никогда не хеширует объекты. Идентичность содержимого — SHA-256 из заголовка `S3VCTR01`, а для объекта без контейнера — SHA-256 самого файла, вычисляемый один раз на версию файла и мемоизируемый в процессе и в `.s3vault-index/`.

Смена бэкенда меняет namespace дискового кэша, поэтому записи S3 и локального хранилища в кэше не пересекаются.

### MinIO / S3-compatible

```yaml
s3:
  endpoint: http://s3.local.example
  region: us-east-1
  bucket: test
  prefix: backups
  path_style: true
```

Для `http://` endpoint задайте его явно; `path_style: true` обычно обязателен. Регион нужен SDK даже если MinIO его не использует.

TLS отдельным ключом не настраивается: его определяет схема `endpoint`. `https://` проверяет сертификат по системному хранилищу (проверка включена по умолчанию), `http://` отключает TLS. Это сознательно — иначе булев флаг и URL смогли бы разойтись, и оператор думал бы, что управляет TLS, не управляя им.

Либо:

```bash
export S3VAULT_S3_ENDPOINT=http://s3.local.example
export S3VAULT_S3_REGION=us-east-1
export S3VAULT_S3_BUCKET=test
export S3VAULT_S3_PATH_STYLE=true
export S3VAULT_S3_ACCESS_KEY=...
export S3VAULT_S3_SECRET_KEY=...
```

Можно опереться на стандартную цепочку AWS (`AWS_ACCESS_KEY_ID`, `~/.aws/credentials`), если не заданы `S3VAULT_S3_ACCESS_KEY` / `SECRET_KEY`.

### Команды

```bash
# Какие файлы ушли бы в хранилище (mtime старше 7 дней)
s3vault archive /data/app --older-than 7d --dry-run --prefix backups

# Загрузка
s3vault archive /data/app --older-than 7d --bucket test --prefix backups --workers 4

# Два префикса в одном проекте — два запуска (или два unit/cron):
s3vault archive /data/sopd --older-than 7d --prefix fs.auto-sopd
s3vault archive /data/avatars --older-than 7d --prefix fs.auto-user-avatars
# → fs.auto-sopd/... и fs.auto-user-avatars/... в бакете

# Загрузка одного файла (без фильтра по mtime)
s3vault upload /var/log/app.log --prefix backups
s3vault upload /data/app/logs/app.log --root /data/app --prefix backups --key logs/app.log

# Скачать и расшифровать в файл (или "-" — stdout)
s3vault download backups/logs/app.log /tmp/app.log
```

Ключ объекта: `prefix` + путь относительно корня скана (`archive <dir>` / `upload --root`). Префикс: `--prefix`, `S3VAULT_S3_PREFIX` или `s3.prefix` в YAML (флаг сильнее). Когда клиент ходит через шлюз, его `--prefix` входит в ключ `PutObject`, а `s3.prefix` шлюза — общий корень (часто пустой, если префиксы задаёт только клиент).

`--older-than`: Go-duration (`24h`, `90m`) плюс `7d`, `30d`, `1w`.

Симлинки по умолчанию пропускаются. Локальный файл после upload остаётся на диске.

`--delete-after-upload` и `--delete-if-exists` удаляют источник только если его версия (размер, mtime, ctime, inode) не изменилась с момента хеширования: файл, перезаписанный между хешем и сетевым ответом, остаётся на месте с ошибкой. При `archive.follow_symlinks: true` удаляется сама ссылка, а не файл, на который она указывает. `archive`/`upload` отказываются работать, если корень скана пересекается с `backend.local.dir` (иначе объекты хранилища архивировались бы в себя и удалялись).

Логи — структурированные в stderr, итоговая строка archive — в stdout (`--output json` для машинного вида).

Первая строка лога любой команды, работающей с хранилищем (`archive`, `upload`, `download`, `server`), показывает выбранный бэкенд и куда именно пишутся объекты:

```text
level=INFO msg="object store ready" op=backend backend=local dir=/srv/s3vault/objects prefix=backups
level=INFO msg="object store ready" op=backend backend=s3 bucket=my-bucket endpoint="" prefix=backups
```

## Шифрование

Режим задаётся `encryption.mode`. RSA **не** шифрует тело файла: только оборачивает случайный AES-ключ (envelope). Большие файлы идут потоком, чанками AES-256-GCM.

Формат объекта зависит от `encryption.mode`. `native`/`command`: сначала фиксированный контейнер `S3VCTR01` (identity, enc, wrap, provider, thumbprint; +128 байт), затем payload; native-шифрование внутри — magic `S3VLT01`. `none`: только payload, без контейнера, а SHA-256 plaintext кладётся в user-metadata объекта. В обоих случаях `download` снимает свой слой сам.

Identity и CryptoPro thumbprint берутся из `S3VCTR01` (на archive — Range GET первых 128 байт). Исключение — `mode=none`: контейнера нет, и identity пишется в S3 user-metadata (`s3vault-sha256`, `s3vault-size`), который читается на `HEAD`. Для контейнерных объектов user-metadata по-прежнему не пишется. Бэкенд должен поддерживать HTTP Range.

Объект без контейнера читается по magic/type-детекции, и громкость сообщения зависит от режима читателя: при `mode=none` это его собственная форма объекта (debug), при `native`/`command` — неожиданная (warn).

### `none` — без шифрования

Значение по умолчанию. В S3 уходит plaintext.

```yaml
encryption:
  mode: none
```

### `native` + `keyfile` — симметричный KEK

Файл шифруется AES-256-GCM. DEK оборачивается тем же AES-GCM ключом из файла: ровно 32 байта или SHA-256 от содержимого файла.

```bash
umask 077
dd if=/dev/urandom of=/etc/s3vault/kek.bin bs=32 count=1
```

```yaml
encryption:
  mode: native
  native:
    wrap: keyfile
    key_file: /etc/s3vault/kek.bin
    chunk_size: 65536
```

Проще в эксплуатации (один секрет). Кто читает `kek.bin`, читает все объекты. Права на файл — `0600`, каталог — `0700`.

#### KEK из окружения, без файла

Для stateless-развёртываний ключ можно держать только в env. Имя переменной задаёт `key_env`; если оно пустое, читается `S3VAULT_ENCRYPTION_NATIVE_KEY`. Значение — 32 байта в base64 или 64 hex-символа, то есть результат `openssl rand -hex 32` или `openssl rand -base64 32`.

```bash
export S3VAULT_ENCRYPTION_NATIVE_KEY="$(openssl rand -hex 32)"
```

```yaml
encryption:
  mode: native
  native:
    wrap: keyfile
    key_env: S3VAULT_ENCRYPTION_NATIVE_KEY   # можно не указывать: это значение по умолчанию
```

Если заданы и `key_file`, и `key_env`, читаемый файл выигрывает. Env используется как fallback, когда файл отсутствует или не читается. Пустой (или состоящий из пробелов) файл — ошибка запуска, а не «хэш от пустой строки»: иначе стенд с обрезанным при монтировании ключом молча получил бы публично известный KEK `sha256("")`. Так можно перевести существующий стенд на env без смены ключа: положите тот же KEK в переменную и уберите файл.

При переходе с `key_file` **не генерируйте новый ключ** — старые объекты им не расшифруются. Для raw-файла из 32 байт:

```bash
export S3VAULT_ENCRYPTION_NATIVE_KEY="$(base64 -w0 /etc/s3vault/kek.bin)"
```

Для файла с hex-текстом старый `loadKEK` брал SHA-256 от содержимого файла, поэтому в env нужно положить именно этот дайджест:

```bash
export S3VAULT_ENCRYPTION_NATIVE_KEY="$(sha256sum /etc/s3vault/kek.hex | cut -d' ' -f1)"
```

Для shared-профиля PostgreSQL KEK не хранится в JSON и не читается из env на каждом запросе: `profile add`/`profile update` берут его из env и запечатывают мастер-ключом БД.

```bash
export PROFILE_KEK="$(openssl rand -hex 32)"
s3vault profile add --name shared-native --file native.json \
  --native-key-env PROFILE_KEK
```

`native.json` в этом случае не содержит `key_file`/`key_env`:

```json
{"mode":"native","native":{"wrap":"keyfile","chunk_size":65536}}
```

Запечатанный KEK привязан к `uid` профиля в БД; файл на диске и переменная окружения после `profile add` больше не нужны. `profile update` без `--native-key-env` очищает запечатанный ключ — это полная замена профиля.

### `native` + `rsa-oaep` — RSA только для ключа

Файл снова AES-256-GCM. DEK шифруется RSA-OAEP (SHA-256). Для upload достаточно публичного ключа; для download — закрытого.

```bash
umask 077
openssl genrsa -out /etc/s3vault/private.pem 2048
openssl rsa -in /etc/s3vault/private.pem -pubout -out /etc/s3vault/public.pem
chmod 600 /etc/s3vault/private.pem
chmod 644 /etc/s3vault/public.pem   # public можно шире
```

```yaml
encryption:
  mode: native
  native:
    wrap: rsa-oaep
    public_key_path: /etc/s3vault/public.pem
    private_key_path: /etc/s3vault/private.pem
    chunk_size: 65536
```

На хосте, который только архивирует, можно оставить `public_key_path`. Хост `download` / `server` держит `private.pem`.

Не используйте RSA напрямую на содержимое логов — в s3vault этого нет.

### `command` — внешняя программа

Поток: stdin → команда → stdout. Без shell, argv списком. Код возврата ≠ 0 — ошибка. stderr обрезается. Секреты передавайте через окружение процесса, не через аргументы.

```yaml
encryption:
  mode: command
  command:
    encrypt: ["/usr/bin/age", "-r", "age1...recipient..."]
    decrypt: ["/usr/bin/age", "-d", "-i", "/etc/s3vault/age-identity"]
    timeout: 30m
```

Подходит `age`, `gpg` (осторожно с pinentry), КриптоПро `cryptcp` (через обёртку, см. ниже), любой фильтр stdin→stdout. Формат объекта тогда свой у команды; `download` запускает decrypt-команду только для объектов с `enc=command` в заголовке (и для legacy-объектов без контейнера); если объект помечен `enc=0`, читатель `command` отказывается.

Пример identity `age`:

```bash
age-keygen -o /etc/s3vault/age-identity
chmod 600 /etc/s3vault/age-identity
```

В `encrypt` укажите публичный recipient из комментария ключа.

#### КриптоПро CSP (`cryptcp`)

Шифрование ГОСТ на Linux — утилита `cryptcp` из КриптоПро CSP. Типичный путь: `/opt/cprocsp/bin/amd64/cryptcp` (на 32-bit — `ia32`). Получатель задаётся **SHA-1 thumbprint** сертификата в хранилище CSP, не путём к файлу `.cer`.

##### Сертификат и контейнер ключа

Самоподписанный сертификат обмена (GOST R 34.10-2012) и контейнер:

```bash
csptest -minica -root \
  -dn "CN=S3 External File Crypt 2026, O=OOO LAB, C=RU" \
  -provtype 80 \
  -provider "Crypto-Pro GOST R 34.10-2012 Cryptographic Service Provider" \
  -container "s3_external_file_crypt_2026" \
  -fcert "mycert.cer" \
  -keytype exchange \
  -until 1825
```

Удаление пароля с контейнера:
```bash
csptest -passwd -change '' -cont '\\.\HDIMAGE\s3_external_file_crypt_2026' -passwd AitahV7i
```

Установка сертификата в хранилище текущего пользователя с привязкой к контейнеру:

```bash
certmgr -inst -store My \
  -file mycert.cer \
  -cont '\\.\HDIMAGE\s3_external_file_crypt_2026'
```

Если `csptest` запускали от root, `-file` может указывать в каталог контейнера, например `/var/opt/cprocsp/keys/root/<имя>/mycert.cer`. Контейнер и сертификат должны быть видны **тому пользователю**, от которого запускается s3vault.

Thumbprint после установки:

```bash
certmgr -list -store My
```

Ищите SHA1 Thumbprint / отпечаток (40 hex-символов без пробелов и двоеточий), например `afa43c43975fbfc700f051fd62016e1571e7e025`.

##### Вызов cryptcp

Сама утилита работает **с путями к файлам**, не как фильтр stdin/stdout:

```bash
cryptcp -encr -der -thumbprint "afa43c43975fbfc700f051fd62016e1571e7e025" test.txt test.txt.enc
cryptcp -decr -nochain -thumbprint "afa43c43975fbfc700f051fd62016e1571e7e025" -pin AitahV7i test.txt.enc test-decoded.txt
```

- `-thumbprint` — SHA-1 сертификата получателя в хранилище.
- `-der` — бинарный CMS в объект (без `-der` cryptcp пишет base64, примерно +33% к размеру ciphertext).
- `-nochain` — не проверять цепочку УЦ (нужно для самоподписанного `csptest -minica`).
- `-pin` — пароль контейнера закрытого ключа, если контейнер защищён. Для `-encr` не нужен.

Для маленьких файлов (~200 B) сам CMS/PKCS#7 всё равно даёт сотни байт оверхеда (сертификат получателя, обёрнутый DEK, ASN.1). Base64 сверху убирается флагом `-der` в [scripts/cryptcp-encrypt](scripts/cryptcp-encrypt); `-decr` принимает и DER, и старые base64-объекты. На больших логах относительный прирост падает.

s3vault в режиме `command` подаёт plaintext на **stdin** и ждёт ciphertext на **stdout**, без shell. Поэтому `cryptcp` нельзя указать напрямую в `encryption.command.encrypt`: диагностический вывод CSP испортит объект в S3. Нужна обёртка, которая пишет временные файлы (`0600`), вызывает `cryptcp`, а в stdout отдаёт только результат. В репозитории: [scripts/cryptcp-encrypt](scripts/cryptcp-encrypt) и [scripts/cryptcp-decrypt](scripts/cryptcp-decrypt).

```bash
install -d -m 0700 /usr/local/libexec/s3vault
install -m 0700 scripts/cryptcp-encrypt scripts/cryptcp-decrypt /usr/local/libexec/s3vault/
# ia32: export CRYPTCP=/opt/cprocsp/bin/ia32/cryptcp
```

Thumbprint — в `encryption.command.thumbprint` и/или вторым аргументом обёртки encrypt (это идентификатор сертификата, не секрет). При upload s3vault пишет его вместе с `provider` (по умолчанию `cryptopro`) в заголовок `S3VCTR01`. При download/server thumbprint для decrypt берётся в порядке: контейнер → legacy metadata → конфиг/argv, и передаётся в обёртку через `CRYPTOPRO_THUMBPRINT`. PIN контейнера — **только** `CRYPTOPRO_PIN`, не YAML и не argv:

```yaml
encryption:
  mode: command
  command:
    provider: cryptopro
    thumbprint: "afa43c43975fbfc700f051fd62016e1571e7e025"
    encrypt: ["/usr/local/libexec/s3vault/cryptcp-encrypt"]
    decrypt: ["/usr/local/libexec/s3vault/cryptcp-decrypt"]
    timeout: 30m
```

```bash
# только на download / server, если контейнер с паролем
export CRYPTOPRO_PIN="..."
```

На машине **archive** достаточно сертификата получателя в хранилище (thumbprint). На машине **download** / **server** должен быть контейнер закрытого ключа того же получателя (и старых thumbprint’ов из контейнера/metadata, пока объекты не перешифрованы); процесс s3vault запускают от пользователя, у которого CSP эти контейнеры видит. Если контейнер закрыт паролем, без `CRYPTOPRO_PIN` расшифровка не пройдёт.

Если на источнике логов **нет** CryptoPro, а на шлюзе (`s3vault server`) уже настроены `encryption.mode=command` и S3-фасад: укажите на клиенте `s3.endpoint` **на шлюз** и его frontend-ключи `server.s3_access_key`/`server.s3_secret_key` (см. «Режимы работы», топология B). `archive`/`upload` положат объект на шлюз по S3, шифрование выполнится там; `download` читает тем же путём. Ключи `S3VAULT_REMOTE_URL`/`S3VAULT_SERVER_TOKEN` удалены.

Legacy-объекты без `S3VCTR01` / без metadata расшифровываются thumbprint’ом из конфига / argv.

Подпись (`-sign`) при архивации не нужна — только `-encr`/`-decr`.

Срок закрытого ключа ГОСТ в СКЗИ ограничен (часто около 1–3 лет). Для архива на годы не выпускайте «один ключ на 50 лет» штатными средствами CSP и не стройте процесс на отключении проверки срока ключа. Рабочая схема: шифровать действующим сертификатом и **перешифровывать** свежим ключом до истечения старого (или хранить аварийный экспорт ключа по регламенту ИБ, это уже не задача s3vault).

### Как выбрать

| Режим | Когда брать |
| --- | --- |
| `none` | Доверенный бакет / SSE на стороне S3 достаточно |
| `native` + `keyfile` | Client-side, один секрет, проще ops |
| `native` + `rsa-oaep` | Upload без приватного ключа на источнике логов |
| `command` | Уже есть `age` / `gpg` / КриптоПро `cryptcp` |

Смена ключа без изменения файла **не** перезаливает объект (skip по plaintext hash). Перешифровка — отдельная операция, её пока нет.

#### Плюсы и минусы

**`none`**

- Плюсы: нулевая сложность и CPU; объекты читаются любым S3-клиентом; нет ключей для ротации.
- Минусы: содержимое видно всем с доступом к бакету (и бэкапам бакета); полагаетесь только на ACL/IAM и опционально SSE провайдера; не подходит, если бакет или оператор хранилища не доверен.

**`native` + `keyfile`**

- Плюсы: client-side AES без внешних утилит; один файл-секрет; быстрый потоковый путь; формат `S3VLT01` свой, понятный s3vault на download/server.
- Минусы: один KEK открывает весь архив — компрометация файла = компрометация истории; KEK нужен и на archive, и на download/server; ротация KEK без перешифровки старых объектов не даёт эффекта (skip по plaintext hash).

**`native` + `rsa-oaep`**

- Плюсы: на машине archive достаточно **публичного** ключа (утечка источника логов не отдаёт расшифровку); приватный ключ только на download/server; тот же быстрый native AES-поток и `S3VLT01`.
- Минусы: нужно хранить и бэкапить `private.pem`; смена пары ключей не перезаливает старые объекты автоматически; RSA оборачивает только DEK (это плюс по дизайну, но ИБ-аудит иногда ожидает «ГОСТ/сертификат» — тогда это не тот режим).

**`command` (age / gpg / произвольный фильтр)**

- Плюсы: можно опереться на уже принятый в компании инструмент; recipient-модель (`age`, gpg) без своего формата ключей s3vault; гибкость argv/env.
- Минусы: зависимость от внешней программы в `PATH`; stderr/pinentry легко сломать пайплайн; формат объекта «чужой» — download **всегда** гоняет decrypt-команду (нет magic auto-detect как у native); сложнее отладка и таймауты (`encryption.command.timeout`).

**`command` + КриптоПро (`cryptcp`)**

- Плюсы: шифрование ГОСТ / сертификаты CSP; соответствует требованиям, где нужен СКЗИ; на archive достаточно сертификата получателя; thumbprint в `S3VCTR01`/metadata позволяет расшифровывать старые объекты после смены сертификата; клиент без CryptoPro может держать `mode: none` и переложить шифрование на шлюз — тогда объект уходит в фасад открытым, а слой кладёт шлюз.
- Минусы: лицензия и установка CSP; обёртки вместо прямого `cryptcp` (stdin/stdout); PIN только через `CRYPTOPRO_PIN`; срок закрытого ключа ГОСТ обычно 1–3 года — нужна плановая перешифровка; тяжелее и медленнее native AES; на download/server нужен контейнер того же (и старых) получателя.


## Тесты против живого S3

Integration-тесты читают корневой `.env` (те же `S3VAULT_*`, что и приложение; переменные процесса имеют приоритет). Если `S3VAULT_S3_ENDPOINT`, `S3VAULT_S3_BUCKET`, `S3VAULT_S3_ACCESS_KEY` и `S3VAULT_S3_SECRET_KEY` не заданы, тесты пропускаются (`t.Skip`), а не падают.

```bash
# .env — не коммитить; см. .env.example
S3VAULT_S3_ENDPOINT=http://s3.example
S3VAULT_S3_BUCKET=test
S3VAULT_S3_REGION=us-east-1
S3VAULT_S3_PATH_STYLE=true
S3VAULT_S3_ACCESS_KEY=...
S3VAULT_S3_SECRET_KEY=...

go test -tags=integration -count=1 -v ./internal/integration/
```

Объекты пишутся под `s3vault-it/` и удаляются в cleanup.

## E2E-стенд

`make e2e` поднимает MinIO из `compose.e2e.yaml` (бакет создаётся через `minio-init`, сам код `CreateBucket` не вызывает) и прогоняет все фазы: `go test -race ./...`, integration-тесты, CLI (archive/upload/download, перезапись по ключу, delete-политики, симлинки), все режимы шифрования, HTTP-сервер (health/ready, Range, метрики, кэш), SigV4-фасад (включая multipart: клиент s3vault грузит 12 МиБ через фасад при заданной части в 5 МиБ и сверяет, что частей ровно три; отдельно проверяет дефолт — 4 МиБ-1 уходят одним `PutObject` без частей, 12 МиБ режутся на три, 32 МиБ на семь; плюс roundtrip побайтово, сверка sha256 multipart- и single-PUT-пути между собой и с прямым MinIO, проверка что `206` не объявляет чек-сумму всего объекта, настоящий `aws s3 cp` на 12 МиБ и пустой спул), локальный бэкенд, индекс дайджестов (warm/cold `List`, `ETag` `GET`=`HEAD`, внешняя перезапись с сохранением `mtime`) и отказы.

```bash
make e2e            # всё
make e2e-up         # только MinIO
make e2e-down       # снести стенд
make e2e-clean      # снести стенд и рабочий каталог
./scripts/e2e.sh index    # одна фаза: go|cli|encrypt|server|facade|postgres|local|index|resilience
```

Стенды детектора шифрования живут отдельно от `e2e.sh` (они проверяют не
сценарии CLI, а инварианты чтения), но тоже прогоняются в CI шагом `make verify`.
Локально нужен поднятый MinIO на `127.0.0.1:9000` и бакет `s3vault` — то есть
`make e2e-up`:

```bash
make verify                  # все три
make verify-detect           # детектор шифрования, T0–T7
make verify-layers           # матрица «сервер × клиент» через фасад
make verify-drift            # дрейф encryption.mode на сервере
```

Подробности — в [docs/decrypt-detection.md](docs/decrypt-detection.md).

Нужен `socat` (для имитации отказа S3) и доступ к Docker. Рабочий каталог — per-uid, `/tmp/s3vault-e2e-$(id -u)`, чтобы два пользователя на одной машине не ломали друг другу сборку бинаря и кэш.

Если MinIO уже поднят (CI-сервис или чужой стенд), compose не трогается:

```bash
S3VAULT_E2E_NO_COMPOSE=1 ./scripts/e2e.sh all
```

Переопределяются через окружение: `S3VAULT_E2E_MINIO_API`, `S3VAULT_E2E_HTTP_PORT`, `S3VAULT_E2E_S3_PORT`, `S3VAULT_E2E_METRICS_PORT`, `S3VAULT_E2E_WORK`, `S3VAULT_E2E_RUN_ID`.

Режим `encryption.mode=command` проверяется подменой `cryptcp` — скриптом `scripts/e2e/fakecryptcp`, который повторяет контракт настоящего `cryptcp` (argv, `CRYPTOPRO_THUMBPRINT` из env, ключевой материал из SHA-1 thumbprint), но **не является криптографией и не ГОСТ**. Он существует, чтобы проверить конвейер s3vault — argv без shell, roundtrip, ротацию ключа, — а не реализацию CryptoPro.

Полезно знать при чтении тестов:

- Ключ объекта = `s3.prefix` + путь **относительно сканируемого корня**. `archive /data/logs` над единственным `app.log` кладёт объект в `<prefix>/app.log`, а не `<prefix>/logs/app.log`.
- Формат native-шифрования — `S3VCTR01 || S3VLT01 || chunks`: магия контейнера в начале объекта, магия шифротекста — сразу за 128-байтовым заголовком.
- Идентичность читается из CRC-заголовка `S3VCTR01`, тело при `Head` не проверяется. Повреждённый AEAD-тег поэтому не мешает `archive` пройти как «идентичный» объект — порчу ловит только `download`. Это осознанный контракт (смена ключей не перезаливает неизменный plaintext), а не пропущенная проверка.
- Клиент, ходящий через шлюз, включает свой `s3.prefix` в ключ объекта (`PutObject`), а шлюз добавляет свой `s3.prefix` общим корнем. Одинаковые префиксы у клиента и шлюза дают ключ с удвоением.
- `--fail-fast` видно только при `--workers 1`. При 4 воркерах все файлы уже в полёте и падают заподряд, поэтому счётчик отказов одинаковый. Стенд проверяет обе стороны, чтобы отличие флагов не осталось на словах.
- Приоритет флагов над окружением проверяется на `--prefix`: объект обязан лечь в `flagprefix/...`, а не в `$S3VAULT_S3_PREFIX/flagprefix/...`.

## HTTP-сервер

Здесь `s3vault server` — это **шлюз** (см. «Режимы работы»): своего хранилища у него нет, он стоит перед хранилищем и сам ходит в него как клиент. Слушает `127.0.0.1:8080` по умолчанию. Единственный фронтенд данных — **S3-совместимый API** (SigV4, path-style): Get/Put/Delete/DeleteObjects/List через `Fetch`/`Archive` (и кэш, если включён). `DeleteObjects` (`POST /bucket?delete`) принимает до 1000 ключей, авторизует каждый ключ до первого удаления и отвечает per-key результатом; удаление несуществующего ключа — успех, как в S3. Без него клиенты, которые чистят репозиторий пакетами (retention WAL-G, `mc rm --recursive`), получали 405, хотя одиночный `DELETE` работал. Список — только ListObjectsV2; запрос v1 (`list-type` ≠ 2 или `marker` без `list-type`) отклоняется с `501 NotImplemented`. Обычный HTTP-слушатель отдаёт только `/health` и `/ready`.

S3-фасад **обязателен**: нужен либо `server.auth.backend=postgres` с DSN, либо пара `server.s3_access_key` / `server.s3_secret_key`. Bearer-токен `server.token` и маршруты `HTTP /files` удалены — шлюз говорит с клиентами только по S3.

```bash
export S3VAULT_SERVER_S3_ACCESS_KEY=vaultak
export S3VAULT_SERVER_S3_SECRET_KEY=vaultsk
# опционально отдельный порт: --s3-listen 127.0.0.1:8333
# иначе multiplex на --listen (/health /ready остаются HTTP-путями)
s3vault server --listen 127.0.0.1:8080

aws --endpoint-url http://127.0.0.1:8080 s3api list-objects-v2 --bucket my-bucket
aws --endpoint-url http://127.0.0.1:8080 s3 cp ./file s3://my-bucket/logs/file --region us-east-1
# клиенту нужен path-style (UsePathStyle / s3ForcePathStyle)
```

### Доступ извне

Любой bind — и loopback, и внешний — требует одного источника identity: либо пары `server.s3_access_key` / `server.s3_secret_key` (env `S3VAULT_SERVER_S3_ACCESS_KEY` / `S3VAULT_SERVER_S3_SECRET_KEY`), либо `server.auth.backend=postgres` с DSN. Смешивать их нельзя: в `postgres`-режиме статические ключи должны быть пустыми, иначе старт падает. Если внешний доступ не нужен, всё равно задайте static-пару или Postgres и ходите через reverse proxy / SSH-туннель. Если задан `server.s3_listen` (или `--s3-listen`) без источника identity — старт падает.

### S3 API (aws-cli / SDK)

Ключи `S3VAULT_SERVER_S3_*` — **frontend** (SigV4 к vault), не путать с `S3VAULT_S3_*` к backend storage. Virtual bucket: `server.s3_bucket` (по умолчанию = `s3.bucket`, а при локальном бэкенде без него — `s3vault`). При `server.s3_bucket_as_prefix` / `S3VAULT_SERVER_S3_BUCKET_AS_PREFIX=true` любое имя bucket в path-style URL допускается и становится префиксом ключа в backend (`s3://reports/a.log` → `{s3.prefix}/reports/a.log` в `s3.bucket`). Head/Get/Put отдают `x-amz-checksum-sha256` (base64 plaintext SHA-256) — но **только на целый объект**. Диапазонный GET (`206`) заголовка не несёт: он описывает байты в теле, а в `206` это диапазон. S3 отвечает на диапазон чек-суммой самого диапазона, считать её на каждый ranged-чтение слишком дорого, поэтому заголовок просто не отдаётся. Это не косметика: `aws s3 cp` качает крупные объекты диапазонами и проверяет чек-сумму, так что ложное значение роняет всю передачу. CreateBucket и virtual-host addressing в v1 нет.

### Пользователи gateway в PostgreSQL

Вместо одной статической пары шлюз может брать S3-креды из PostgreSQL. Каждому пользователю задаются прозрачный префикс и, опционально, ссылки на общий профиль шифрования слоя шлюза и общую цель S3.

```bash
export S3VAULT_SERVER_AUTH_BACKEND=postgres
export S3VAULT_SERVER_AUTH_DSN='postgres://s3vault@127.0.0.1:5432/s3vault?sslmode=disable'
export S3VAULT_SERVER_AUTH_MASTER_KEY="$(head -c 32 /dev/urandom | base64)"
# server.s3_access_key / server.s3_secret_key в этом режиме должны быть пустыми
```

Схема создаётся автоматически при старте `server` и команд `user`/`target`/`profile`. Профили шифрования и цели — **общие сущности**: создаются один раз и назначаются пользователям по имени.

```bash
# общий профиль шифрования
s3vault profile add --name shared-native --file native.json
s3vault profile list

# общая цель
s3vault target add --name archive-a --profile target.json
s3vault target list

s3vault user add --name alice --prefix tenant-a \
    --encryption-profile shared-native --s3-target archive-a
# access_key_id=... secret_key=... — секрет показывается один раз
s3vault user add --name bob --prefix tenant-b \
    --encryption-profile shared-native --s3-target archive-a
s3vault user list
s3vault user rotate --access-key S3V...
s3vault user disable --access-key S3V...
s3vault user enable --access-key S3V...
s3vault user update --access-key S3V... --prefix tenant-d --force
s3vault user update --access-key S3V... --s3-target other-target --force
s3vault user update --access-key S3V... --clear-s3-target --force

# изменение сущности действует на всех привязанных пользователей
s3vault target update --name archive-a --profile target2.json --force
s3vault profile update --name shared-native --file native2.json --force

# удалить можно только несвязанную сущность
s3vault target remove --name archive-a
s3vault profile remove --name shared-native
```

Префикс **прозрачный**: клиент делает `s3://bucket/report.pdf`, шлюз пишет `s3.prefix/tenant-a/report.pdf`, а `ListObjectsV2` возвращает `report.pdf`. Префиксы обязательны, уникальны и не должны пересекаться (`a` и `a/b` — ошибка). `server.s3_bucket_as_prefix` в Postgres-режиме запрещён.

Профиль шифрования — строка `s3vault_encryption_profiles`; отсутствие ссылки означает глобальный `encryption` шлюза. Ключ можно держать в файле (legacy), в env или запечатать в БД:

```json
{
  "mode": "native",
  "native": {
    "wrap": "keyfile",
    "key_file": "/etc/s3vault/users/alice/kek.bin",
    "chunk_size": 65536
  }
}
```

Stateless-вариант — без `key_file`/`key_env` в JSON, ключ запечатывается мастер-ключом БД:

```bash
export PROFILE_KEK="$(openssl rand -hex 32)"
s3vault profile add --name shared-native --file native2.json \
  --native-key-env PROFILE_KEK
```

```json
{"mode":"native","native":{"wrap":"keyfile","chunk_size":65536}}
```

В БД `config` не содержит ключа: рядом лежат `kek_nonce`/`kek_ciphertext`, привязанные к `uid` профиля. `profile update --native-key-env VAR` перезапечатывает ключ, `profile update` без флага очищает его. Env-вариант без запечатывания тоже возможен: `"key_env": "S3VAULT_ENCRYPTION_NATIVE_KEY"`; значение читается процессом шлюза.

`mode=none|native|command` обязателен. Для `native` нужен `private_key_path` (`rsa-oaep`), `key_file`/`key_env` или запечатанный KEK в БД; для `command` — `encrypt`, `decrypt` argv и `thumbprint`. Пути к ключам — абсолютные. Один профиль можно назначить нескольким пользователям; изменение профиля действует на всех. При чтении объект выбирается по `enc` из `S3VCTR01`: сначала профиль пользователя, затем глобальный профиль шлюза, но только если алгоритм отличается. Одинаковый алгоритм с другими ключами fallback-ом не покрывается.

Клиенты `archive`/`upload`/`download` не знают о БД: они указывают `s3.endpoint` на фасад и используют выданные `access_key_id`/`secret_key`. Перешифровки существующих объектов и ротации мастер-ключа нет: смена профиля может сделать старые объекты нечитаемыми.

#### Конечный S3 пользователя

Опционально пользователь БД может работать с собственным S3-хранилищем. Клиент этого не видит: у него по-прежнему один виртуальный bucket и относительные ключи. Цель задаётся полным профилем при `user add`/`user update`:

```json
{
  "endpoint": "https://s3.example.com",
  "region": "us-east-1",
  "bucket": "alice-archive",
  "prefix": "vault",
  "path_style": true,
  "access_key": "AKIA...",
  "secret_key": "...",
  "session_token": "",
  "storage_class": "STANDARD_IA",
  "sse_kms": {
    "key_id": "arn:aws:kms:us-east-1:123456789012:key/abc",
    "context": {"tenant": "alice"},
    "bucket_key": true
  }
}
```

```bash
chmod 600 alice-target.json
s3vault target add --name archive-a --profile alice-target.json
# одна цель назначается нескольким пользователям
s3vault user add --name alice --prefix tenant-a --s3-target archive-a
s3vault user add --name alice2 --prefix tenant-a2 --s3-target archive-a
s3vault user update --access-key S3V... --s3-target archive-b --force
s3vault user update --access-key S3V... --clear-s3-target --force
s3vault target list         # имя, bucket/endpoint, prefix, SSE/класс, users
s3vault target list --output json
```

- **Общая сущность, а не копия.** `s3vault_targets` хранит цель один раз; пользователь ссылается на неё через `s3_target_uid`. `target update` меняет цель у всех привязанных, `user update --s3-target` меняет ссылку у одного. Секрет цели хранится в строке цели, AAD — `s3.secret_key:<target_uid>`/`s3.session_token:<target_uid>`; переименование цели не требует перешифровки.
- **Полная замена, без слияния.** Непустая цель задаёт endpoint, region, bucket, prefix, path-style и креды целиком. Глобальные `s3.*` креды и `s3.prefix` для такого пользователя не применяются: иначе отсутствующий `secret_key` молча отправил бы чужие креды на чужой endpoint. Отсутствующие обязательные поля — ошибка, а не «взять глобальное».
- **SSE-KMS и класс хранения — необязательные write-side параметры цели.** `sse_kms` (в том числе `{}` = ключ KMS по умолчанию) включает `ServerSideEncryption: aws:kms` на `PutObject` и `CreateMultipartUpload`; можно задать `key_id`, `context` и `bucket_key`. Если `sse_kms` нет, шлюз не отправляет SSE-заголовки и конечный S3 применяет свои настройки. `storage_class` уходит как `x-amz-storage-class` **как есть**: список AWS не ограничивает значение, поэтому можно передать `ICE`, `COLD`, `COLDLINE` и другие классы совместимого провайдера (1..64 байта, без пробелов и управляющих символов); пустое значение означает «не передавать». Совместимость значения с конечным S3 — на операторе; AWS `GLACIER`/`DEEP_ARCHIVE` требуют restore перед GET.
- **Отображение ключей:** `target.prefix / user.prefix / client_key`. При `NULL` — как раньше: `s3.prefix / user.prefix / client_key`. Клиент видит только свой ключ; `ListObjectsV2` срезает оба префикса.
- **Пул store'ов.** В `postgres`-режиме шлюз держит ограниченный пул `ObjectStore` по отпечатку цели (`server.auth.target_pool_max`, `target_pool_idle`), а не создаёт store на каждый запрос. Сам store строится при первом запросе пользователя с этой целью; сетевых проверок на старте нет.
- **Кэш identity.** `Lookup` выполняется на каждый запрос, но разрешённый principal живёт `server.auth.cache_ttl` (по умолчанию **1s**, `0` выключает): disable/rotate/смена профиля или цели видны в пределах этого окна, а не «на следующем запросе». Промах и истечение всегда идут в БД, ошибка БД кэшем не маскируется. Профиль шифрования кэшируется по отпечатку ключевого материала (содержимое PEM/KEK-файлов, значение env), поэтому смена ключа тоже видна на следующем запросе, а неизменный RSA-ключ не парсится заново.
- **Смена и сброс цели объекты не переносят.** Старые ключи остаются в старом хранилище и через шлюз больше не адресуются; `Delete`/`Put` действуют только на текущую цель. Вернуть доступ можно, только вернув прежнюю цель. `--force` — единственная защита.
- **Секреты цели** (`secret_key`, `session_token`) шифруются тем же мастер-ключом AES-256-GCM в строке `s3vault_targets` и не попадают в `config jsonb`, `target list`/`user list`, логи и argv. `access_key` цели — не секрет, но в JSON-выводе не показывается. Файл `--profile` содержит секрет: права `0600` — ответственность оператора; `-` читает stdin.
- **Удаление ограничено ссылками.** `target remove`/`profile remove` отказывают, пока сущность назначена пользователям (`ON DELETE RESTRICT`). Сначала `user update --clear-s3-target`/`--clear-encryption`.
- **Отказы.** Ошибка/невалидность цели в реестре — `500` (испорченная строка), недоступность БД — `503`, ошибка целевого S3 (сеть, чужие 403) — `500`, а не `403`. `/ready` цели не проверяет: отказ одного бэкенда не выводит из ротации весь шлюз.
- **Ограничения:** одна цель на пользователя, без выбора цели клиентом; `http://` отключает TLS до неё; своего CA/прокси/assume-role нет; временный `session_token` (STS) обновляется оператором вручную; `s3.multipart_part_size` остаётся глобальным.

### Чтение: HEAD, range и спул запросов

- **HEAD отвечает по метаданным.** `HeadObject` не скачивает тело: длина, ETag (plaintext SHA-256) и checksum берутся из заголовка `S3VCTR01` — одного 128-байтного range; `HeadObject` добавляется только для legacy-объекта без контейнера (его идентичность живёт в user-metadata). Раньше HEAD материализовал объект целиком — на 10 ГиБ это были 10 ГиБ трафика и расшифровки на каждый HEAD. Для legacy-объекта без объявленного размера первая материализация теперь запоминается по версии объекта (ETag/LastModified/размер), поэтому повторные HEAD не скачивают его снова.
- **Range не скачивает объект целиком.** `Fetch.Open` отдаёт `ServeContent` ленивый seekable-ридер: для `mode=none` plaintext-диапазон смещается на 128 байт контейнера, для `native` читаются и расшифровываются только нужные чанки (`stride = 4 + chunk + 16`, у каждого чанка свой nonce). Первое окно — 256 КиБ; при последовательном чтении оно удваивается до 4 МиБ, поэтому полный GET 256 МиБ стоит ~64 запроса к бэкенду вместо 1024, а seek сбрасывает окно, и случайный доступ по-прежнему читает по 256 КиБ. `If-Range`/`If-None-Match` и 206 остаются на stdlib. Для `mode=command` (CryptoPro) случайного доступа нет — такие объекты по-прежнему материализуются в файл.
- **Холодное чтение — один `Get`.** Идентичность берётся из заголовка того же потока, поэтому исчезли предварительные `HEAD` + 128-байтный range. Параллельные холодные GET одного ключа при выключенном кэше схлопываются в одну загрузку и один файл (refcount), последний читатель его удаляет.
- **Изменение поведения:** на потоковом пути битый объект обнаруживается уже после отправки `200` — клиент видит оборванное тело и проваливает проверку ETag/checksum. С включённым кэшем и на fallback-путях поведение прежнее (чистая ошибка до ответа).

| ключ | env | по умолчанию | что делает |
| --- | --- | --- | --- |
| `server.spool_dir` | `S3VAULT_SERVER_SPOOL_DIR` | `{cache.dir}-spool` | каталог request-спула: тело `PutObject` на время хэширования и plaintext для не-seekable чтений; `0700`, файлы `0600` |
| `server.spool_ttl` | `S3VAULT_SERVER_SPOOL_TTL` | `1h` | возраст осиротевшего файла спула, после которого его удаляет сборщик фасада |
| `server.put_max_bytes` | `S3VAULT_SERVER_PUT_MAX_BYTES` | `5368709120` (5 ГиБ) | лимит тела одного `PutObject`/`UploadPart`; превышение — `413 EntityTooLarge` |

Каталог спула не пересекается с `cache.dir`, `server.multipart_dir` и `backend.local.dir` — пересечение отвергается на старте, как и у multipart.

### Multipart на фасаде

**Multipart реализует шлюз, и клиенту не нужно ничего знать про шлюз.** Поведение клиента не меняется: он шлёт то, что шлёт, и фасад собирает. Это важно, потому что границу выбирает не s3vault — AWS SDK переключается на multipart на размере части (`s3.multipart_part_size`), прочитав первую часть ещё до `CreateMultipartUpload`. Фасад, не умеющий multipart, отвечает на такой `POST` `405` — и ломает все файлы больше порога.

Размер части — **выбор писателя, а не переговоры**: столько клиент и отправляет, и любое S3-совместимое хранилище (включая фасад) примет любой допустимый размер. Это не «клиент подстраивается под возможности шлюза» — это размер его собственных запросов, и одинаковый раз отправится что в AWS, что в MinIO, что в фасад.

| ключ | env | по умолчанию | что делает |
| --- | --- | --- | --- |
| `s3.multipart_part_size` | `S3VAULT_S3_MULTIPART_PART_SIZE` | `5242880` (5 МиБ) | размер одной части в байтах; границы S3 — от `5242880` до `5368709120`; `0` = не задано, берётся дефолт |

Два следствия, и оба — контракт, а не деталь:

- **Это же значение — порог начала multipart.** Тело не больше одной части уходит одиночным `PutObject` и сессию не открывает. Дефолт равен 5 МиБ, то есть тому, что SDK делал и без этого ключа: файл на 12 МиБ — три части. Подняв ключ до 25 МиБ, тот же файл ушёл бы одним `PutObject` вообще без multipart.
- **Плюс — пропускная способность, минус — память.** SDK держит `Concurrency + 1` буферов ровно по этому размеру: дефолт 5 МиБ — это примерно 30 МиБ в полёте при concurrency 5, и каждый МиБ, добавленный ключом, стоит ещё ~5 МиБ там. `Concurrency` намеренно не связан с размером части: выведенное значение меняло бы параллелизм загрузки без единого заданного ключа.

Значение вне диапазона отвергается на старте, с именем ключа в сообщении, — а не на первой же загрузке.

Поддержаны `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListParts`. Части склеиваются шлюзом и уходят в хранилище **одним** объектом через обычный `archive.UploadFile` — то есть накладывается ровно один слой шлюза, как при одиночном `PUT`, и `download` снимает их попарно как обычно. На пике сборки в каталоге спула лежит примерно удвоенный объём объекта (части плюс склеенный файл).

Спул — отдельный каталог, **не** `cache.dir`: у кэша свои инварианты (TTL, сборщик, блокировки) и он по умолчанию выключен, а multipart обязан работать всегда.

| ключ | env | по умолчанию | что делает |
| --- | --- | --- | --- |
| `server.multipart_dir` | `S3VAULT_SERVER_MULTIPART_DIR` | `{cache.dir}-multipart` | каталог спула (соседний с кэшем, не внутри), `0700`; части `0600` |
| `server.multipart_ttl` | `S3VAULT_SERVER_MULTIPART_TTL` | `24h` | сколько живёт сессия без новых `UploadPart` |
| `server.multipart_sweep_interval` | `S3VAULT_SERVER_MULTIPART_SWEEP_INTERVAL` | `15m` | как часто сборщик чистит спул; `0` — выключить |
| `server.multipart_max_sessions` | `S3VAULT_SERVER_MULTIPART_MAX_SESSIONS` | `64` | больше живых сессий — вытесняется самая давно тронутая |
| `server.multipart_max_bytes` | `S3VAULT_SERVER_MULTIPART_MAX_BYTES` | `0` | лимит байт на одну сессию; `0` — без ограничения |

**Сборщик не опция.** Без него прерванный multipart навсегда оставил бы данные на диске: этот каталог не принадлежит ни одному другому таймеру в процессе. Сессия живёт в памяти процесса, поэтому перезапуск шлюза теряет незавершённые загрузки; при старте каталог спула очищается целиком, и в кластере шлюзов с общим каталогом не сойдётся.

**Тот же plaintext-риск, что у кэша:** в спуле лежат данные клиента. Держите каталог на локальном диске с запасом по месту и учитывайте в `0700`.

На хосте **без** CryptoPro / S3-ключей клиент указывает `s3.endpoint` **на фасад шлюза** и его frontend-ключи (см. «Режимы работы», топология B) — `download` читает тем же путём, отдельного канала записи нет.

- `GET /health` — процесс жив.
- `GET /ready` — дешёвый HEAD в бэкенде хранения.
- Prometheus: отдельный `server.metrics_listen` (по умолчанию `127.0.0.1:9090`), путь `/metrics`. Без меток с полным path. На `archive`/`upload`/`download` тот же endpoint можно поднять на время команды через `--metrics-listen`.
- Кэш: по умолчанию выкл. (`cache.enabled` / `S3VAULT_CACHE_ENABLED`). Вкл.: каталог `0700`, файлы `0600`, id = SHA-256(namespace бэкенда, key, enc fingerprint). `s3vault cache stats` / `cache clear`.
- Удалённые ключи (`remote.url`, `remote.rate_limit_bps`, `server.token`) отвергаются на старте — Viper молча игнорирует неизвестные ключи, поэтому устаревший ключ без этого guard’а тихо менял бы поведение.

SIGTERM/SIGINT — graceful `Shutdown` (HTTP + optional S3 listen + metrics).

## Дальше

CI настроен и живёт в `.github/workflows/`, всё на push/PR в `main`, кроме `release.yml` — он на тегах `v*`:

- `go.yml` — build, vet, `go test -race -shuffle=on -count=1`, gofmt, проверка `go.mod`/`go.sum` на tidiness; матрица `1.26` + `stable`;
- `lint.yml` — golangci-lint; `security.yml` — govulncheck (гейт) и gosec (`continue-on-error`);
- `integration.yml` и `e2e.yml` — свои MinIO-сервисы, бакет создаётся через awscli, сам код `CreateBucket` не зовёт;
- `release.yml` + `.goreleaser.yml` — сборка и публикация по тегу.

Две оговорки про обходные пути — это калибровка, а не недосмотр: `lint.yml` гоняется с `only-new-issues: true` (в дереве сотни давних находок, в основном `wsl_v5`, массово их править запрещено — новые всё равно роняют сборку), а `gosec` помечен `continue-on-error` по той же причине.

Чего правда нет: Docker-образ **ни разу не собран** — у исполнителя не было доступа к docker daemon, так что проверялось только то, что проверяется без него. Первую `docker build` прогнать руками. Локально гоняются `make test`, `make e2e` и `make verify` — см. «Тесты против живого S3» и «E2E-стенд».


## Roadmap
* Несколько `s3_target` на пользователя и выбор цели клиентом; сейчас у пользователя одна цель, но один и тот же профиль можно назначить нескольким пользователям.