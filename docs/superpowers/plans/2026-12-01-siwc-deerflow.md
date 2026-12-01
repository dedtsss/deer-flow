# План SIWC для DeerFlow

> **Для исполнителей:** использовать `superpowers:executing-plans` и выполнять пункты по одному, сначала тесты. Каждый пункт завершается независимой проверкой.

**Цель:** добавить отдельный, app-specific SIWC-провайдер DeerFlow на официальном Responses API с OAuth входом владельца и локальным хранением профиля.

**Архитектура:** OAuth helper на устройстве владельца выпускает проверенный профиль. Импорт на VM связывает его со стабильным host ID и локальным store. `SIWCChatModel` использует существующий `ChatOpenAI` Responses путь и динамический HTTPX auth для refresh.

**Стек:** Python 3.12, `httpx`, `langchain-openai`, `cryptography`, `PyJWT[crypto]`; все уже используются или добавляются только для OIDC подписи.

**Спецификация:** `docs/superpowers/specs/2026-12-01-siwc-deerflow-design.md`.

## Общие ограничения

- OAuth scopes: `openid profile email offline_access resource.invoke chatgpt.tokens.use.direct`; inference закрыт без точного `chatgpt.tokens.use.direct`.
- Authorization Code + PKCE `S256`, свежие `state`/`nonce`, проверка ID token подписи/JWKS/issuer/audience/expiry/nonce.
- Только `https://api.openai.com/v1/models`, `https://api.openai.com/v1/responses` и discovery `revocation_endpoint`.
- Любой Responses вызов должен содержать `store=false` и `stream=true`; успех только `response.completed`.
- Никаких внешних credential/helper конфигов; только локальный профиль VM, 0700/0600, атомарная запись и сериализация refresh.
- SIWC-код, модельный профиль, Access, tunnel и контейнеры не менять до отдельного согласия/доступной штатной процедуры. Отдельно владелец 01.12.2026 разрешил безопасную обратимую настройку исследовательских подключений самого DeerFlow после резервной копии и schema-проверки; API credentials не добавлять.
- Не вызывать реальный SIWC/OAuth/API в тестах и не использовать платный API.

## Риски, которые закрепляют тесты

1. Нет/ошибочен `chatgpt.tokens.use.direct` — импорт и inference блокируются до сетевого вызова.
2. Callback с неправильным `state`, `nonce`, issuer, audience, подписью, expiry или `client_id` — профиль не сохраняется.
3. Параллельное обновление — только один refresh; вращённый refresh token сохраняется атомарно.
4. Отзыв/`invalid_grant` — дальнейшее использование прекращается, секреты удаляются, никакого fallback.
5. Ошибка/обрыв Responses stream, usage limit или отсутствие `response.completed` — ответ не считается успешным; API origin неизменяем, `store=false`, `stream=true`.

---

### Task 1: OAuth profile, защищённое хранилище, refresh и revoke

**Файлы:**
- Создать `backend/packages/harness/deerflow/siwc_auth.py`
- Создать `backend/tests/test_siwc_provider.py`
- Изменить `backend/packages/harness/pyproject.toml`, `backend/pyproject.toml`, `backend/uv.lock` при добавлении PyJWT

**Шаги:**
- [x] Написать offline-тесты на некорректные scopes и OIDC claim validation; подтвердить fail-closed поведение.
- [x] Реализовать discovery/JWKS validation и OAuth token exchange с HTTPX; проверить через mock.
- [x] Добавить atomic `0600` profile store, `0700` directory, stable VM host ID и fail-closed проверки файла; проверить права/ссылки/частичную запись.
- [x] Проверить одновременный refresh с fake token endpoint.
- [x] Добавить межпроцессную сериализацию refresh, token rotation, `invalid_grant` handling и revoke; проверить на fake endpoint.
- [x] Запустить offline suite credentials/provider (`23 passed`).

### Task 2: Responses provider и пользовательские команды

**Файлы:**
- Создать `backend/packages/harness/deerflow/models/siwc_provider.py`
- Создать `backend/packages/harness/deerflow/models/siwc_cli.py`
- Расширить `backend/tests/test_siwc_provider.py`
- Документировать в `backend/docs/` рядом с provider

**Шаги:**
- [x] Написать transport tests для sync/async: bearer token, официальный origin, `stream=true`, `store=false`, tools и модельный каталог.
- [x] Реализовать `SIWCChatModel` поверх поддерживаемого `ChatOpenAI` Responses API; обеспечить динамическую auth перед запросом.
- [x] Проверить terminal event tests: `response.completed`, failed, incomplete, usage-limit и interrupted stream; неполный ответ не считается успехом.
- [x] Реализовать локальный `login` с callback, PKCE/state/nonce, ID token validation и mode `0600`; реальные credentials не выводятся.
- [x] Реализовать VM `import`, `models`, `status`, `revoke`; login только в локальном браузере, импорт только после SSH-переноса, без общего web OAuth endpoint.
- [x] Прогнать offline suite обоих HTTP путей: `23 passed`; проверена помощь CLI. Полный backend suite не выполнялся.

### Task 3: приёмочная инструкция, PR и контрольная точка

**Файлы:**
- Создать `backend/docs/siwc-chatgpt-subscription.md`
- Возможное изменение `backend/docs/` индекса модели

**Шаги:**
- [x] Описать setup без секретов, личный consent, stdin/SSH import, подбор модели, smoke test, revoke и точечный rollback.
- [ ] Проверить полный diff и выполнить оставшиеся релевантные factory tests; полный backend `make test` + `make test-blocking-io` ещё не выполнены.
- [ ] Создать проверяемую PR-цель в пользовательском форке; не отправлять изменения в `bytedance/deer-flow`.
- [ ] Добавить в Issue #743 контрольную точку с PR/проверками и точным следующим действием владельца.
- [ ] Остановиться до реального личного OAuth согласия и сквозной model/tool приёмки. Не закрывать Issue и не сливать PR.
