# OPA Auth Service

HTTP-сервис на Go с авторизацией через встроенный OPA.

## Запуск

```bash
go run . -addr :8080 -jwt-secret super-secret-key -policy policies/authz.rego
```

## Генерация токена

```bash
# Токен с ролью reader
TOKEN=$(go run ./cmd/gentoken -roles reader -secret super-secret-key)

# Токен с ролью admin
TOKEN=$(go run ./cmd/gentoken -roles admin -secret super-secret-key)
```

## Примеры curl

```bash
# Успешный запрос (reader, GET /resource)
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/resource

# Отказ в доступе (reader, POST) — 403
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8080/resource

# Без токена — 401
curl http://localhost:8080/resource
```

## Тесты

```bash
# Go unit-тесты
go test ./...

# OPA policy тесты (требуется opa CLI)
opa test policies/ -v
```

## Политика авторизации

Правила в `policies/authz.rego`:
- `reader` — доступ только к GET-запросам
- `admin` — доступ к любому HTTP-методу
- По умолчанию — запрет (`default allow := false`)

## Hot-reload

Политика автоматически перезагружается при изменении файла (polling каждые 2 сек).
Измените `policies/authz.rego` на лету — новые правила применятся без перезапуска сервиса.
