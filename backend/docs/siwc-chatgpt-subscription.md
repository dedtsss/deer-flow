# Sign in with ChatGPT для DeerFlow

Это подготовка локального входа владельца для одной self-hosted DeerFlow VM. Реальный вход не выполняется автоматически: владелец сам видит официальный экран согласия и решает, выдавать ли разрешение `chatgpt.tokens.use.direct`.

## До согласия

Потребуются Python 3.11+ на macOS, Linux или WSL, доступ к подготовленному исходнику и `httpx` с `PyJWT[crypto]`. Локальная команда открывает только официальный `auth.openai.com`; обратный адрес — случайный loopback `http://127.0.0.1:<port>/auth/callback`. Ни пароль, ни код входа, ни токен не вводятся в DeerFlow или чат.

На сервере получите стабильный идентификатор VM:

```sh
cd /path/to/deer-flow
export DEER_FLOW_PROJECT_ROOT=/path/to/deer-flow
export DEER_FLOW_HOME=/path/to/deer-flow/backend/.deer-flow
PYTHONPATH=backend/packages/harness python -m deerflow.siwc_cli host-id
```

На личном компьютере из каталога с подготовленным исходником установите зависимости в отдельное виртуальное окружение и выполните вход, подставив только показанный `urn:uuid:...`:

```sh
python3 -m venv .venv-siwc
. .venv-siwc/bin/activate
python -m pip install httpx 'PyJWT[crypto]'
PYTHONPATH=backend/packages/harness python -m deerflow.siwc_cli login --host-id 'urn:uuid:...'
```

На экране OpenAI проверьте название DeerFlow, тип доступа и выданные разрешения. Откажитесь, если экран или scope отличаются. Файл профиля сохраняется только на личном компьютере в `~/.local/share/deer-flow-siwc/profile.json` с режимом `0600`; не загружайте его в чат, облачный диск, Issue или Git.

## Защищённый перенос на HangarVPS

После входа передайте файл только через SSH непосредственно на Hangar. Не используйте буфер обмена, shell history, обычное вложение или общий каталог. Пример из личного терминала:

```sh
ssh <user>@<vm> 'umask 077; mkdir -p ~/.local/share/deer-flow-siwc; cat > ~/.local/share/deer-flow-siwc/incoming.json' < ~/.local/share/deer-flow-siwc/profile.json
```

Локальный shell передаёт файл через stdin по SSH и не печатает его содержимое. После переноса на сервер:

```sh
chmod 600 ~/.local/share/deer-flow-siwc/incoming.json
cd /path/to/deer-flow
DEER_FLOW_PROJECT_ROOT=/path/to/deer-flow DEER_FLOW_HOME=/path/to/deer-flow/backend/.deer-flow PYTHONPATH=/path/to/deer-flow/backend/packages/harness python -m deerflow.siwc_cli import ~/.local/share/deer-flow-siwc/incoming.json
rm -f ~/.local/share/deer-flow-siwc/incoming.json
DEER_FLOW_PROJECT_ROOT=/path/to/deer-flow DEER_FLOW_HOME=/path/to/deer-flow/backend/.deer-flow PYTHONPATH=/path/to/deer-flow/backend/packages/harness python -m deerflow.siwc_cli status
```

Импорт повторно проверяет подпись OpenAI, владельца, scope и совпадение host ID. Рабочие credentials хранятся отдельно в runtime directory DeerFlow (`siwc/credentials.json`, каталог `0700`, файл `0600`) и не в конфигурации приложения.

## Проверка и отзыв

`models` запрашивает официальный список моделей. Один модельный запрос или вызов инструмента может расходовать подписочную квоту. Сначала владелец проверяет и отдельно разрешает этот расход; приёмка требует затем безопасного синтетического модельного запроса и read-only вызова инструмента.

После согласия владельца выбранную строку модели можно подключить к обычному списку `models` в `config.yaml`:

```yaml
models:
  - name: chatgpt-subscription
    use: deerflow.models.siwc_provider:SIWCChatModel
    model: <точный-id-из-команды-models>
```

Не задавайте API key или `base_url` для этой записи. До сохранения нового профиля модели сохраните копию текущего `config.yaml`; проверьте schema/health и выполните один согласованный smoke test. При сбое верните точную копию.

```sh
cd /path/to/deer-flow
export DEER_FLOW_PROJECT_ROOT=/path/to/deer-flow
export DEER_FLOW_HOME=/path/to/deer-flow/backend/.deer-flow
export PYTHONPATH=/path/to/deer-flow/backend/packages/harness
python -m deerflow.siwc_cli models
python -m deerflow.siwc_cli revoke
```

Отзыв вызывает официальный OAuth revocation endpoint и удаляет локальный профиль. При `invalid_grant` повторите локальный вход с тем же выданным `client_id` и ожидаемым `subject`; не регистрируйте новое приложение без необходимости.

## Откат подготовленной интеграции

Пока конфигурация модели не переключена на SIWC, рабочую модель не затрагивайте. Чтобы остановить подписочную интеграцию, выполните `revoke`, удалите только `siwc/credentials.json`, `siwc/host_id` и `siwc/credentials.lock` после подтверждения отзыва, затем восстановите сохранённые `config.yaml` и `extensions_config.json` из точных резервных копий. Откат MCP-настроек и skills делается независимо от SIWC. Не удаляйте runtime home целиком.

Сквозная готовность подтверждается только после личного consent владельца, импорта на VM, проверки квоты, model response и tool call. До этого статус — «адаптер и инструкция подготовлены», а не «подписочная модель работает».
