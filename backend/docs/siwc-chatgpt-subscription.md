# Sign in with ChatGPT для DeerFlow

Это подготовка локального входа владельца для одной self-hosted DeerFlow VM. Реальный вход не выполняется автоматически: владелец сам видит официальный экран согласия и решает, выдавать ли разрешение `chatgpt.tokens.use.direct`.

## До согласия

Потребуются Python 3.11+ на macOS, Linux или WSL, доступ к подготовленному исходнику и `httpx` с `PyJWT[crypto]`. Локальная команда открывает только официальный `auth.openai.com`; обратный адрес — случайный loopback `http://127.0.0.1:<port>/auth/callback`. Ни пароль, ни код входа, ни токен не вводятся в DeerFlow или чат.

После обычного review/deploy подготовьте на Hangar отдельное root-only окружение утилиты. Оно нужно только для официального OAuth обмена и локального импорта; Gateway image и его зависимости эта команда не меняет. Версии взяты из `backend/uv.lock`:

```sh
cd /opt/deer-flow
sudo python3 -m venv /opt/deer-flow-siwc-cli-venv
sudo /opt/deer-flow-siwc-cli-venv/bin/python -m pip install --no-input 'httpx==0.28.1' 'PyJWT[crypto]==2.15.0'
sudo chmod 0700 /opt/deer-flow-siwc-cli-venv
sudo env DEER_FLOW_PROJECT_ROOT=/opt/deer-flow DEER_FLOW_HOME=/opt/deer-flow/backend/.deer-flow PYTHONPATH=/opt/deer-flow/backend/packages/harness /opt/deer-flow-siwc-cli-venv/bin/python -m deerflow.siwc_cli host-id
```

Храните окружение и SIWC-профиль только на Hangar. На текущем Compose `DEER_FLOW_HOME` указывает на bind mount `/opt/deer-flow/backend/.deer-flow`, а Gateway не задаёт отдельный `user`; перед переносом проверьте, что владелец runtime-каталога совпадает с UID процесса Gateway. Если менялись compose, путь или service user, остановитесь и согласуйте путь/права вместо расширения доступа.

На личном компьютере из каталога с подготовленным исходником установите зависимости изолированно и выполните вход, подставив только показанный `urn:uuid:...`:

```sh
python3 -m venv .venv-siwc
. .venv-siwc/bin/activate
python -m pip install 'httpx==0.28.1' 'PyJWT[crypto]==2.15.0'
PYTHONPATH=backend/packages/harness python -m deerflow.siwc_cli login --host-id 'urn:uuid:...'
```

На экране OpenAI проверьте название DeerFlow, тип доступа и выданные разрешения. Откажитесь, если экран или scope отличаются. Файл профиля сохраняется только на личном компьютере в `~/.local/share/deer-flow-siwc/profile.json` с режимом `0600`; не загружайте его в чат, облачный диск, Issue или Git.

## Защищённый перенос на HangarVPS

После входа передайте профиль непосредственно из stdin локальной команды в импортёр на Hangar. Так файл не создаётся во временном каталоге сервера. Не используйте буфер обмена, shell history, обычное вложение или общий каталог. Выполните в личном терминале, заменив SSH-адрес на штатный адрес Hangar:

```sh
ssh -T desktopcmd@<hangar-host> 'sudo env DEER_FLOW_PROJECT_ROOT=/opt/deer-flow DEER_FLOW_HOME=/opt/deer-flow/backend/.deer-flow PYTHONPATH=/opt/deer-flow/backend/packages/harness /opt/deer-flow-siwc-cli-venv/bin/python -m deerflow.siwc_cli import -' < ~/.local/share/deer-flow-siwc/profile.json
```

Локальный shell передаёт файл через SSH stdin; содержимое не печатается. Импорт повторно проверяет подпись OpenAI, владельца, scope и совпадение host ID. Команда должна завершиться успешно до проверки статуса. Для следующих локальных запросов модели и отзыва выполните на Hangar:

```sh
sudo env DEER_FLOW_PROJECT_ROOT=/opt/deer-flow DEER_FLOW_HOME=/opt/deer-flow/backend/.deer-flow PYTHONPATH=/opt/deer-flow/backend/packages/harness /opt/deer-flow-siwc-cli-venv/bin/python -m deerflow.siwc_cli status
```

Рабочие credentials хранятся отдельно в runtime directory DeerFlow (`siwc/credentials.json`, каталог `0700`, файл `0600`) и не в конфигурации приложения. Этот каталог смонтирован в Gateway как `/app/backend/.deer-flow/siwc`.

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
sudo env DEER_FLOW_PROJECT_ROOT=/opt/deer-flow DEER_FLOW_HOME=/opt/deer-flow/backend/.deer-flow PYTHONPATH=/opt/deer-flow/backend/packages/harness /opt/deer-flow-siwc-cli-venv/bin/python -m deerflow.siwc_cli models
sudo env DEER_FLOW_PROJECT_ROOT=/opt/deer-flow DEER_FLOW_HOME=/opt/deer-flow/backend/.deer-flow PYTHONPATH=/opt/deer-flow/backend/packages/harness /opt/deer-flow-siwc-cli-venv/bin/python -m deerflow.siwc_cli revoke
```

Отзыв вызывает официальный OAuth revocation endpoint и удаляет локальный профиль. При `invalid_grant` повторите локальный вход с тем же выданным `client_id` и ожидаемым `subject`; не регистрируйте новое приложение без необходимости.

## Откат подготовленной интеграции

Пока конфигурация модели не переключена на SIWC, рабочую модель не затрагивайте. Чтобы остановить подписочную интеграцию, выполните `revoke` и проверьте, что `siwc/credentials.json` удалён; затем отдельно удалите только `siwc/host_id` и `siwc/credentials.lock`, а root-only окружение — командой `sudo rm -rf /opt/deer-flow-siwc-cli-venv`. Если модель уже переключали, восстановите только сохранённую до SIWC копию `config.yaml`, предварительно сверив её с текущим файлом и сохранив посторонние изменения. `extensions_config.json` не восстанавливайте: SIWC не меняет MCP-конфигурацию. Откат MCP-настроек и skills выполняется независимо. Не удаляйте runtime home целиком.

Сквозная готовность подтверждается только после личного consent владельца, импорта на VM, проверки квоты, model response и tool call. До этого статус — «адаптер и инструкция подготовлены», а не «подписочная модель работает».
